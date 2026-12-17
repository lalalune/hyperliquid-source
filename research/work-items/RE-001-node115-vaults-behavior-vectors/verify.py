#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 vault FDEs for the Rust `vaults` crate (behavior vectors).

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  checked_ratio  0x14ca350..0x14ca3e4  -> src/vaults/tests/checked_ratio_115.tsv
  vault_new      0x44ae320..0x44ae805  -> src/vaults/tests/vault_new_115.tsv
  share_split    0x44af2f0..0x44b04b6  -> src/vaults/tests/share_split_115.tsv

    python3 research/work-items/RE-001-node115-vaults-behavior-vectors/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-vaults-behavior-vectors/verify.py --write   # regenerate rows
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
import vault_split_body115 as Vsplit  # noqa: E402

TESTS = ROOT / "src/vaults/tests"
RESULT = PACKET / "verification.json"
M64 = (1 << 64) - 1


def f64(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lcg(seed):
    state = seed
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & M64
        yield state


# --------------------------------------------------------------------------- checked_ratio
RATIO, RATIO_END = 0x14CA350, 0x14CA3E4
TINY_VA, NEG_TINY_VA = 0x459BA0, 0x458FA0


def ratio_specials():
    tiny, neg_tiny = bits(1e-15), bits(-1e-15)
    out = [0, 1 << 63, bits(1.0), bits(-1.0), bits(0.5), bits(2.0), bits(1e6), bits(1e10), bits(1e300), bits(1e-300),
           bits(5e-324), bits(2.2250738585072014e-308), bits(1.7976931348623157e308), bits(1.7976931348623157e308) - 1,
           0x7FEEFFFFFFFFFFFF, 0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0xFFF8000000000000,
           0x7FF0000000000001, 0x7FF4000000000000, bits(2.0 ** 1023), bits(2.0 ** 1022),
           tiny, tiny + 1, tiny - 1, neg_tiny, neg_tiny + 1, neg_tiny - 1, bits(5e-16), bits(-5e-16), bits(2e-15),
           bits(-2e-15), bits(0.05), bits(1.0 / 19.0), bits(86400.0), bits(20.0)]
    return out + [value | 1 << 63 for value in out[2:14]]


def ratio_pairs():
    specials = ratio_specials()
    seen = set()
    for numerator in specials:
        for denominator in specials:
            seen.add((numerator, denominator))
            yield numerator, denominator
    rng = lcg(0x115)
    for _ in range(600):
        a, b = next(rng), next(rng)
        numerator = a if a & 1 else a & ((1 << 63) - 1)
        denominator = b
        if (numerator, denominator) not in seen:
            yield numerator, denominator
    for exponent in range(-60, 60):
        yield bits(1.2345 * 2.0 ** exponent), bits(3.21 * 2.0 ** (-exponent // 2))


RATIO_HEADER = "numerator_bits\tdenominator_bits\tvalid\tquotient_bits"


def ratio_rows(image, patches=None, sink=None):
    machine = x.Machine(image, patches)
    if sink is not None:
        sink.append(machine)
    for numerator, denominator in ratio_pairs():
        machine.xmm[0] = numerator
        machine.xmm[1] = denominator
        valid = machine.run(RATIO, {}) & 0xFF
        if valid > 1:
            raise x.EvidenceError("non-bool tag %#x" % valid)
        quotient = machine.xmm[0] & M64
        if valid and not (f64(quotient) == f64(quotient) and abs(f64(quotient)) < float("inf")):
            raise x.EvidenceError("accepted a non-finite quotient")
        yield "%#018x\t%#018x\t%d\t%s" % (numerator, denominator, valid, "%#018x" % quotient if valid else "-")


RATIO_CONTROLS = (  # (address, original, replacement)
    (0x14CA36F, 0xEF, 0xEE),  # finite limit: DBL_MAX rejected
    (0x14CA38F, 0x76, 0x77),  # numerator <= 0 branch
    (0x14CA399, 0x76, 0x77),  # negative numerator above -1e-15 clamp
    (0x14CA3AB, 0x77, 0x73),  # denominator < 1e-15 (strict) on the clamp path
    (0x14CA3C3, 0x77, 0x73),  # denominator < 1e-15 (strict) on the main path
    (0x14CA3B5, 0x77, 0x73),  # negative numerator rejection edge
    (0x14CA3C7, 0x5E, 0x5C),  # divsd -> subsd
    (0x14CA3DA, 0x7F, 0x7E),  # quotient finite limit
    (0x14CA3E1, 0x9C, 0x9F),  # setl -> setg
)


# --------------------------------------------------------------------------- Vault::new (0x44ae320)
VNEW, VNEW_END = 0x44AE320, 0x44AE805
VNEW_UNWIND_START = 0x44AE7E7
LOCKUP_VA, COMM_VA = 0x454110, 0x4593E0
SLOT_DEALLOC, FN_DEALLOC = 0x64DF4A0, 0x635DE30
SLOT_DEPOSIT, FN_DEPOSIT = 0x64E7BB0, 0x44AE810
SLOT_MEMCPY, FN_MEMCPY = 0x64DF508, 0x90000001
FN_DROP_VAULT, FN_DROP_DEP = 0x44E0B60, 0x44E1250
ERR_SENTINEL = 0x8000000000000019

VNEW_HEADER = (
    "initial_usd\tname_len\tname_cap\tdesc_len\tdesc_cap\tchain_id\tzero_comm\tdep_ok\t"
    "status\terr_tag\terr_payload\trel_tag\tcomm_bits\tlockup_bits\tflags\tdeallocs\tdrop_vault\tdrop_dep"
)


class VaultNewRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[SLOT_DEALLOC] = FN_DEALLOC
        self.memory.statics[SLOT_DEPOSIT] = FN_DEPOSIT
        self.memory.statics[SLOT_MEMCPY] = FN_MEMCPY
        self.slots = {
            FN_DEALLOC: self.hook_dealloc,
            FN_DEPOSIT: self.hook_deposit,
            FN_MEMCPY: self.hook_memcpy,
        }
        self.calls = {
            FN_DROP_VAULT: self.hook_drop_vault,
            FN_DROP_DEP: self.hook_drop_dep,
        }

    def hook_dealloc(self, m):
        self.deallocs += 1

    def hook_drop_vault(self, m):
        self.drop_vault += 1

    def hook_drop_dep(self, m):
        self.drop_dep += 1

    def hook_memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.memory.copy(dst, src, count)
        m.regs[x.RAX] = dst

    def hook_deposit(self, m):
        sret = m.regs[x.RDI]
        vault_ptr = m.regs[x.RSI]
        leader_ptr = m.regs[x.RDX]
        usd = m.regs[x.RCX]
        time_ptr = m.regs[x.R8]
        is_deposit = m.regs[x.R9] & 0xFF
        ctx_ptr = m.memory.read(m.regs[x.RSP], 8)
        if (leader_ptr != self.leader_addr or time_ptr != self.time_addr or
                ctx_ptr != self.ctx_addr or is_deposit != 1 or usd != self.expected_usd):
            raise x.EvidenceError("deposit_move_core arguments mismatch")
        self.dep_called += 1
        self.dep_vault_snapshot = m.memory.bytes_at(vault_ptr, 0xB8)
        if self.dep_ok:
            m.memory.write(sret, 8, 0)
            for off in range(8, 0xB0, 8):
                m.memory.write(sret + off, 8, 0)
        else:
            m.memory.write(sret, 8, ERR_SENTINEL)
            for off in range(8, 0x80, 8):
                m.memory.write(sret + off, 8, 0)
            m.memory.write(sret + 0x10, 2, 0x0A)
        m.regs[x.RAX] = sret

    def call_new(self, initial_usd, name_len, name_cap, desc_len, desc_cap, chain_id, zero_comm, dep_ok):
        mem = self.memory
        mem.reset(0x4000)
        sret = x.HEAP_BASE + 0x100
        vault_addr = x.HEAP_BASE + 0x300
        leader_addr = x.HEAP_BASE + 0x320
        action_addr = x.HEAP_BASE + 0x400
        time_addr = x.HEAP_BASE + 0x500
        ctx_addr = x.HEAP_BASE + 0x600
        name_buf = x.HEAP_BASE + 0x1000
        desc_buf = x.HEAP_BASE + 0x2000

        v_bytes = bytes(range(1, 21))
        l_bytes = bytes(range(0x21, 0x35))
        t_bytes = struct.pack("<QI", 1700000000, 123456)
        mem.put_bytes(vault_addr, v_bytes)
        mem.put_bytes(leader_addr, l_bytes)
        mem.put_bytes(time_addr, t_bytes)
        for off in range(0, 0x100, 8):
            mem.write(sret + off, 8, 0)
        mem.write(action_addr + 0x10, 8, name_cap)
        mem.write(action_addr + 0x18, 8, name_buf if name_cap else 1)
        mem.write(action_addr + 0x20, 8, name_len)
        mem.write(action_addr + 0x28, 8, desc_cap)
        mem.write(action_addr + 0x30, 8, desc_buf if desc_cap else 1)
        mem.write(action_addr + 0x38, 8, desc_len)
        mem.write(action_addr + 0x40, 8, initial_usd)

        self.leader_addr = leader_addr
        self.time_addr = time_addr
        self.ctx_addr = ctx_addr
        self.expected_usd = initial_usd
        self.dep_ok = dep_ok
        self.dep_called = 0
        self.deallocs = 0
        self.drop_vault = 0
        self.drop_dep = 0
        self.dep_vault_snapshot = None

        ret = self.run(
            VNEW,
            {x.RDI: sret, x.RSI: vault_addr, x.RDX: chain_id, x.RCX: leader_addr, x.R8: zero_comm, x.R9: action_addr},
            stack=(time_addr, ctx_addr),
        )
        if ret != sret:
            raise x.EvidenceError("sret return mismatch")
        status = mem.read(sret, 8)
        if status == 0:
            v = mem.bytes_at(sret + 8, 0xB8)
            if v[0x80:0x8C] != t_bytes or v[0x8C:0xA0] != v_bytes or v[0xA0:0xB4] != l_bytes:
                raise x.EvidenceError("vault header fields corrupted")
            rel_tag = struct.unpack_from("<Q", v, 0)[0]
            comm_bits = struct.unpack_from("<Q", v, 0x70)[0]
            lockup_bits = struct.unpack_from("<Q", v, 0x78)[0]
            flags = struct.unpack_from("<I", v, 0xB4)[0]
            return (0, "-", "-", str(rel_tag), "%#018x" % comm_bits, "%#018x" % lockup_bits,
                    hex(flags), self.deallocs, self.drop_vault, self.drop_dep)
        if status == 1:
            err_tag = mem.read(sret + 0x10, 2)
            if err_tag == 0x154:
                payload = str(mem.read(sret + 0x18, 8))
            elif err_tag == 0x158:
                payload = str(mem.read(sret + 0x28, 8))
            else:
                payload = "-"
            return (1, hex(err_tag), payload, "-", "-", "-", "-", self.deallocs, self.drop_vault, self.drop_dep)
        raise x.EvidenceError("unexpected status %#x" % status)


def vnew_cases():
    # Amount rejections (0x154 and 0x01) with both cap==0 and cap>0 to exercise every dealloc branch
    for usd in (0xCCCCCCCCCCCCCCC, 0xCCCCCCCCCCCCCCD, M64, 0, 1, 99_999_999):
        for nc, dc in ((0, 0), (16, 0), (0, 32), (16, 32)):
            yield usd, 5, nc, 20, dc, 3, 0, 1
    # Name rejections: >100 (0x158), <3 (0x03), 51..=100 (0x04)
    for nlen in (0, 1, 2, 51, 100, 101, 256):
        for nc, dc in ((0, 0), (128, 0), (0, 32), (128, 32)):
            yield 100_000_000, nlen, nc, 20, dc, 3, 0, 1
    # Description rejections: >250 (0x158), <=9 (0x05)
    for dlen in (0, 1, 9, 251, 500):
        for nc, dc in ((0, 0), (16, 0), (0, 256), (16, 256)):
            yield 100_000_000, 10, nc, dlen, dc, 3, 0, 1
    # Priority checks: multiple failures simultaneously -> must report earliest error in order
    yield 0xCCCCCCCCCCCCCCC, 0, 0, 0, 0, 3, 0, 1
    yield 50_000_000, 200, 0, 500, 0, 3, 0, 1
    yield 100_000_000, 101, 0, 0, 0, 3, 0, 1
    yield 100_000_000, 2, 0, 300, 0, 3, 0, 1
    yield 100_000_000, 51, 0, 5, 0, 3, 0, 1
    # Valid configs across boundaries, chain IDs, commission flags, and deposit Ok/Err
    for usd in (100_000_000, 100_000_001, 0xCCCCCCCCCCCCCCB):
        for nlen in (3, 50):
            for dlen in (10, 250):
                for chain_id in (0, 1, 2, 3, 4, 255):
                    for zero_comm in (0, 1):
                        for dep_ok in (0, 1):
                            if usd != 100_000_000 and (nlen != 3 or dlen != 10 or chain_id not in (0, 3)):
                                continue
                            yield usd, nlen, 64, dlen, 256, chain_id, zero_comm, dep_ok


def vnew_rows(image, patches=None, sink=None):
    rig = VaultNewRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for case in vnew_cases():
        out = rig.call_new(*case)
        yield "\t".join(map(str, (*case, *out)))


VNEW_CONTROLS = (  # (address, original, replacement)
    (0x44AE358, 0x73, 0x77),  # initial_usd >= MAX (jae -> ja)
    (0x44AE360, 0x77, 0x73),  # initial_usd > 99_999_999 (ja -> jae)
    (0x44AE3C4, 0x72, 0x76),  # name_len < 101 (jb -> jbe)
    (0x44AE3FE, 0x03, 0x04),  # name_len < 3 immediate
    (0x44AE411, 0x33, 0x32),  # name_len < 51 immediate
    (0x44AE430, 0x72, 0x76),  # desc_len < 251 (jb -> jbe)
    (0x44AE493, 0x86, 0x82),  # desc_len <= 9 (jbe -> jb)
    (0x44AE4AC, 0x03, 0x02),  # chain_id == 3 mainnet check
    (0x44AE4F6, 0x75, 0x74),  # zero_comm flag (jne -> je)
    (0x44AE5C9, 0x85, 0x84),  # deposit Err sentinel check (jne -> je)
)


# --------------------------------------------------------------------------- Vault::share_split (0x44af2f0)
SPLIT, SPLIT_END = 0x44AF2F0, 0x44B04B6
SPLIT_HEADER = (
    "vault_tag\tvault\tleader\tdepositor\tchild_vaults\tratio_bits\trate_bits\tlimit\tbal0\tbal1\t"
    "counter\titems\tdefault_amount\tamounts\teffect\toutcome\tfinal_counter\tfinal_items\t"
    "limit_usd_bits\tleader_comm_bits\tgap_bits\tunits_bits\tkeep_usd_bits\tkeep_raw\thas_leader\t"
    "leader_payout_raw\tdebit_spend\tapply_neg_delta"
)

SPLIT_CONTROLS = (
    (0x44AF2FD, 0x88, 0x89),
    (0x44AF3EA, 0x83, 0x82),
    (0x44AF47C, 0x75, 0x74),
    (0x44AF4EF, 0x84, 0x85),
    (0x44AF5A6, 0x00, 0x01),
    (0x44AF743, 0x74, 0x75),
    (0x44AF794, 0x82, 0x83),
    (0x44AF8BB, 0x00, 0x01),
    (0x44AF981, 0x01, 0x00),
    (0x44AFA5E, 0x76, 0x77),
    (0x44AFB2C, 0x88, 0x89),
    (0x44AFCFA, 0x84, 0x85),
)


def split_cases():
    return [
        c for c in list(Vsplit.named_cases()) + list(Vsplit.random_cases(240))
        if c.effect != "rekey" and c.set_count <= len(c.set_keys)
    ]


def split_rows(image, patches=None, sink=None):
    # vault_split_body115 uses its own Image wrapper backed by the same ELF blob
    vimg = Vsplit.F.Image(image.blob)
    if not Vsplit.LOCATION:
        sites = Vsplit.locations(vimg)
        for name, va in Vsplit.EVENT_SITES.items():
            Vsplit.LOCATION[name] = sites[va]
    harness = Vsplit.Harness(vimg, patches=patches, limit=120000 if patches else None)
    for case in split_cases():
        out, log, mem = harness.run(case)
        children = ",".join(k.hex() for k in case.set_keys[:case.set_count]) or "-"
        items_s = ";".join(
            f"{k.hex()}:{v[0]:#018x}:{v[1]}:{v[2]}" for k, v in sorted(case.items.items())
        ) or "-"
        amts_s = ";".join(f"{k.hex()}:{v}" for k, v in sorted(case.amounts.items())) or "-"
        if case.effect == "rewrite":
            eff_s = f"rewrite:{case.rewrite[0]}:{case.rewrite[1]}"
        else:
            eff_s = case.effect

        final_counter, final_entries = mem
        final_items_s = ";".join(f"{u}:{s3}" for u, s3 in final_entries) or "-"
        kind = out[0]
        if kind == "none":
            out_s = "none"
            tail = ("-",) * 10
        elif kind == "error":
            out_s = "error"
            tail = ("-",) * 10
        elif kind == "panic":
            if out[1] == Vsplit.PANIC_SITES["negative_units"]:
                out_s = "panic_neg"
            elif out[1] == Vsplit.PANIC_SITES["relookup"]:
                out_s = "panic_missing"
            else:
                raise x.EvidenceError("unexpected split panic %#x" % out[1])
            tail = ("-",) * 10
        elif kind == "ok":
            out_s = "ok"
            rec = dict(out[1])
            lim_b, lcomm_b = struct.unpack("<QQ", rec[8])
            gap_b, units_b = struct.unpack("<QQ", rec[0x18])
            keep_usd_b, = struct.unpack("<Q", rec[0x28])
            keep_raw, ltag = struct.unpack("<qQ", rec[0xB0])
            has_leader = 1 if ltag == Vsplit.TAG_SOME else 0
            debit_spend = next(e[3] for e in log if e[0] == "debit")
            apply_neg = next(e[2] for e in log if e[0] == "apply")
            credits = [e[3] for e in log if e[0] == "credit"]
            leader_payout_raw = credits[0] if has_leader else 0
            tail = (
                f"{lim_b:#018x}", f"{lcomm_b:#018x}", f"{gap_b:#018x}", f"{units_b:#018x}",
                f"{keep_usd_b:#018x}", str(keep_raw), str(has_leader), str(leader_payout_raw),
                str(debit_spend), str(apply_neg),
            )
        else:
            raise x.EvidenceError("unexpected split outcome %r" % (out,))
        yield "\t".join((
            str(case.tag), case.vault.hex(), case.leader.hex(), case.key.hex(), children,
            f"{case.ratio:#018x}", f"{case.rate:#018x}", str(case.limit),
            str(case.balances[0]), str(case.balances[1]), str(case.counter),
            items_s, str(case.default_amount), amts_s, eff_s,
            out_s, str(final_counter), final_items_s, *tail,
        ))
    if sink is not None:
        class _Seen:
            seen = set(harness.machine.counts.keys())
        sink.append(_Seen())


# --------------------------------------------------------------------------- runner
def mutate(image, rows_fn, address, original, replacement, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x (got %#x want %#x)" % (
            address, image.blob[image.offset(address)], original))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows_fn(image, {address: replacement})):
            changed += want != got
    except (x.Halt, x.EvidenceError, Vsplit.Halt, Vsplit.EvidenceError, Vsplit.Panicked):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def split_decode_vas(image, start, end):
    vimg = Vsplit.F.Image(image.blob)
    def read(va, count):
        off = vimg.offset(va)
        return vimg.blob[off:off + count]
    vas = []
    va = start
    while va < end:
        row = Vsplit.decode(read, va)
        vas.append(row.va)
        va = row.next
    return vas


def section(image, name, start, end, header, rows_fn, controls, table_path, unwind_start=None, decode_vas=None):
    if image.exact_fde(start) != (start, end):
        raise x.EvidenceError("%s FDE moved" % name)
    sink = []
    machine_rows = list(rows_fn(image, None, sink))
    seen = set().union(*(m.seen for m in sink))
    results = [mutate(image, rows_fn, *row, machine_rows) for row in controls]
    body = decode_vas(image, start, end) if decode_vas else [row.va for row in x.decode_range(image, start, end)]
    reachable = [va for va in body if unwind_start is None or va < unwind_start]
    missed = [hex(va) for va in reachable if va not in seen]
    unwind_insns = [hex(va) for va in body if unwind_start is not None and va >= unwind_start]
    table = header + "\n" + "\n".join(machine_rows) + "\n"
    offset = image.offset(start)
    return table, {
        "start": hex(start), "end": hex(end),
        "instructions": len(body),
        "reachable_instructions": len(reachable),
        "executed_reachable": len(reachable) - len(missed),
        "not_executed": missed,
        "unwind_landing_pad_instructions": unwind_insns,
        "body_sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "controls": results,
        "rows": {"path": str(table_path.relative_to(ROOT)), "count": len(machine_rows),
                 "sha256": hashlib.sha256(table.encode()).hexdigest()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    rel = image.relative()
    if rel.get(SLOT_DEALLOC) != FN_DEALLOC or rel.get(SLOT_DEPOSIT) != FN_DEPOSIT:
        raise x.EvidenceError("Vault::new slot moved")
    for name, address, want in (
        ("tiny", TINY_VA, bits(1e-15)),
        ("neg_tiny", NEG_TINY_VA, bits(-1e-15)),
        ("lockup_20", LOCKUP_VA, bits(20.0)),
        ("lockup_86400", LOCKUP_VA + 8, bits(86400.0)),
        ("leader_comm", COMM_VA, bits(0.1)),
    ):
        if int.from_bytes(image.blob[image.offset(address):image.offset(address) + 8], "little") != want:
            raise x.EvidenceError("%s constant moved" % name)

    result = {"target_sha256": x.SHA256, "sections": {}}
    tables = {}
    for name, start, end, header, rows_fn, controls, fname, unwind_start, dec_fn in (
        ("checked_ratio", RATIO, RATIO_END, RATIO_HEADER, ratio_rows, RATIO_CONTROLS, "checked_ratio_115.tsv", None, None),
        ("vault_new", VNEW, VNEW_END, VNEW_HEADER, vnew_rows, VNEW_CONTROLS, "vault_new_115.tsv", VNEW_UNWIND_START, None),
        ("share_split", SPLIT, SPLIT_END, SPLIT_HEADER, split_rows, SPLIT_CONTROLS, "share_split_115.tsv", None, split_decode_vas),
    ):
        path = TESTS / fname
        tables[path], info = section(image, name, start, end, header, rows_fn, controls, path, unwind_start, dec_fn)
        result["sections"][name] = info

    text = json.dumps(result, indent=1) + "\n"
    if write:
        for table_path, table in tables.items():
            table_path.write_text(table)
        RESULT.write_text(text)
    else:
        for table_path, table in tables.items():
            if table_path.read_text() != table:
                raise x.EvidenceError("stored rows differ: %s" % table_path)
        if RESULT.read_text() != text:
            raise x.EvidenceError("stored result differs")
    for name, info in result["sections"].items():
        print("%s: %d rows, %d/%d reachable insns, %d controls (%s..%s)" % (
            name, info["rows"]["count"], info["executed_reachable"], info["reachable_instructions"],
            len(info["controls"]), info["start"], info["end"]))


if __name__ == "__main__":
    main()
