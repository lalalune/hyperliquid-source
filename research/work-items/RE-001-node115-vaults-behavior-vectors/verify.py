#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 vault FDEs for the Rust `vaults` crate (behavior vectors).

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  checked_ratio          0x14ca350..0x14ca3e4  -> src/vaults/tests/checked_ratio_115.tsv
  vault_new              0x44ae320..0x44ae805  -> src/vaults/tests/vault_new_115.tsv
  share_split            0x44af2f0..0x44b04b6  -> src/vaults/tests/share_split_115.tsv
  distribute             0x44a97b0..0x44aad40  -> src/vaults/tests/distribute_115.tsv
  max_withdrawable       0x44abfb0..0x44ac60e  -> src/vaults/tests/max_withdrawable_115.tsv
  protected_vault_set_a  0x421a3c0..0x421a51b  -> src/vaults/tests/protected_vault_set_a_115.tsv
  protected_vault_set_b  0x421a520..0x421a67b  -> src/vaults/tests/protected_vault_set_b_115.tsv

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


# --------------------------------------------------------------------------- Vault::distribute (0x44a97b0)
DIST, DIST_END = 0x44A97B0, 0x44AAD40
DIST_UNWIND_START = 0x44AAD00
SLOT_DIST_OVERFLOW, FN_DIST_OVERFLOW = 0x64E4EA8, 0x4524E40
SLOT_DIST_MAX, FN_DIST_MAX = 0x64EAAD8, 0x44AC610
SLOT_DIST_BAL, FN_DIST_BAL = 0x64E5078, 0x446BDD0
SLOT_DIST_DEBIT, FN_DIST_DEBIT = 0x64E7170, 0x447DB40
SLOT_DIST_FMT, FN_DIST_FMT = 0x64DF6E8, 0x141E3A0
SLOT_DIST_LAZY, FN_DIST_LAZY = 0x64DF9F0, 0x5C87D50
SLOT_DIST_UNWRAP, FN_DIST_UNWRAP = 0x64DF830, 0x1680C10
SLOT_DIST_PANIC, FN_DIST_PANIC = 0x64DF6A0, 0x1680C30
DIST_LAZY_FLAG = 0x64F01D8

FN_DIST_AMT = 0x44A9430
FN_DIST_DELTA_INS = 0x3CD8D30
FN_DIST_ITER_NEXT = 0x4505330
FN_DIST_CREDIT = 0x4472EA0
FN_DIST_ENTRY = 0x3CCF5D0
FN_DIST_ENTRY_OR = 0x3F152C0
FN_DIST_DMAP_GET = 0x3CEADE0
FN_DIST_FOL_GET = 0x3CEACB0
FN_DIST_DMAP_BSEARCH = 0x4553FD0
FN_DIST_ERRNEW = 0x44E0810

DIST_HEADER = (
    "requested_usd\tvault_equity\tmax_distributable\tvault_withdrawable\tleader_comm_bits\tfollowers\t"
    "outcome\ttag\tdistributed_usd\ttotal_ledger_change\ttotal_commission\tleader_residual\t"
    "non_pos_warnings\tfinal_followers"
)


def s64(val):
    val &= M64
    return val - (1 << 64) if val & (1 << 63) else val


class DistributeRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[SLOT_DIST_OVERFLOW] = FN_DIST_OVERFLOW
        self.memory.statics[SLOT_DIST_MAX] = FN_DIST_MAX
        self.memory.statics[SLOT_DIST_BAL] = FN_DIST_BAL
        self.memory.statics[SLOT_DIST_DEBIT] = FN_DIST_DEBIT
        self.memory.statics[SLOT_DIST_FMT] = FN_DIST_FMT
        self.memory.statics[SLOT_DEALLOC] = FN_DEALLOC
        self.memory.statics[SLOT_DIST_LAZY] = FN_DIST_LAZY
        self.memory.statics[SLOT_DIST_UNWRAP] = FN_DIST_UNWRAP
        self.memory.statics[SLOT_DIST_PANIC] = FN_DIST_PANIC
        self.memory.statics[DIST_LAZY_FLAG] = 0
        self.slots = {
            FN_DIST_OVERFLOW: self.h_overflow,
            FN_DIST_MAX: self.h_max_dist,
            FN_DIST_BAL: self.h_bal,
            FN_DIST_DEBIT: self.h_debit,
            FN_DIST_FMT: self.h_fmt,
            FN_DEALLOC: self.h_noop,
            FN_DIST_LAZY: self.h_noop,
            FN_DIST_UNWRAP: self.h_panic,
            FN_DIST_PANIC: self.h_panic,
        }
        self.calls = {
            FN_DIST_AMT: self.h_amount,
            FN_DIST_DELTA_INS: self.h_delta_ins,
            FN_DIST_ITER_NEXT: self.h_iter_next,
            FN_DIST_CREDIT: self.h_credit,
            FN_DIST_ENTRY: self.h_entry,
            FN_DIST_ENTRY_OR: self.h_entry_or,
            FN_DIST_DMAP_GET: self.h_dmap_get,
            FN_DIST_FOL_GET: self.h_fol_get,
            FN_DIST_DMAP_BSEARCH: self.h_dmap_bsearch,
            FN_DIST_ERRNEW: self.h_errnew,
        }

    def h_noop(self, m):
        pass

    def h_overflow(self, m):
        self.overflows += 1

    def h_panic(self, m):
        raise x.Panicked("distribute_panic")

    def h_amount(self, m):
        if self.debited and self.requested_usd is None:
            m.regs[x.RAX] = 0
        else:
            m.regs[x.RAX] = self.vault_equity & M64

    def h_max_dist(self, m):
        m.regs[x.RAX] = self.max_distributable & M64

    def h_bal(self, m):
        addr = m.memory.bytes_at(m.regs[x.RSI], 20)
        if addr == self.vault_bytes:
            m.regs[x.RAX] = self.vault_withdrawable & M64
        else:
            m.regs[x.RAX] = self.leader_withdrawable & M64

    def h_debit(self, m):
        addr = m.memory.bytes_at(m.regs[x.RSI], 20)
        amt = m.regs[x.RDX]
        if not self.debited:
            self.debited = True
            self.distributed_usd = amt
        else:
            self.residual_leader_debit = amt

    def h_credit(self, m):
        addr = m.memory.bytes_at(m.regs[x.RSI], 20)
        amt = m.regs[x.RDX]
        if not self.iter_done:
            if self.loop_credit_parity == 0:
                self.payout_transfers.append(amt)
                self.loop_credit_parity = 1
            else:
                self.payout_comms.append(amt)
                self.loop_credit_parity = 0
        else:
            self.residual_vault_credit = amt

    def h_fmt(self, m):
        self.non_pos_warnings += 1
        sret = m.regs[x.RDI]
        m.memory.write(sret, 8, 0)
        m.memory.write(sret + 8, 8, 1)
        m.memory.write(sret + 16, 8, 0)
        m.regs[x.RAX] = sret

    def h_delta_ins(self, m):
        dmap_ptr = m.regs[x.RDI]
        addr = m.memory.bytes_at(m.regs[x.RSI], 20)
        val = s64(m.regs[x.RDX])
        buf = self.dmap_buf
        m.memory.put_bytes(buf, addr)
        m.memory.write(buf + 0x18, 8, val & M64)
        # VecDeque header at dmap_ptr: cap=1, ptr=buf, head=0, len=1
        m.memory.write(dmap_ptr, 8, 1)
        m.memory.write(dmap_ptr + 8, 8, buf)
        m.memory.write(dmap_ptr + 16, 8, 0)
        m.memory.write(dmap_ptr + 24, 8, 1)
        self.dmap_slots[addr] = buf + 0x18
        m.regs[x.RAX] = 0

    def h_iter_next(self, m):
        if self.iter_idx < len(self.fol_ptrs):
            kptr, vptr = self.fol_ptrs[self.iter_idx]
            self.iter_idx += 1
            m.regs[x.RAX] = kptr
            m.regs[x.RDX] = vptr
            m.keep_rdx = True
        else:
            self.iter_done = True
            m.regs[x.RAX] = 0
            m.regs[x.RDX] = 0
            m.keep_rdx = True

    def h_entry(self, m):
        sret = m.regs[x.RDI]
        addr = m.memory.bytes_at(m.regs[x.RDX], 20)
        m.memory.put_bytes(sret, addr)
        m.regs[x.RAX] = sret

    def h_entry_or(self, m):
        addr = m.memory.bytes_at(m.regs[x.RDI], 20)
        slot = self.dmap_slots.get(addr)
        if slot is None:
            slot = self.slot_cursor
            self.slot_cursor += 8
            m.memory.write(slot, 8, 0)
            self.dmap_slots[addr] = slot
        m.regs[x.RAX] = slot

    def h_dmap_get(self, m):
        addr = m.memory.bytes_at(m.regs[x.RSI], 20)
        slot = self.dmap_slots.get(addr)
        if slot is None:
            slot = self.slot_cursor
            self.slot_cursor += 8
            m.memory.write(slot, 8, 0)
            self.dmap_slots[addr] = slot
        m.regs[x.RAX] = slot

    def h_fol_get(self, m):
        m.regs[x.RAX] = self.dummy_leader_fol

    def h_dmap_bsearch(self, m):
        m.regs[x.RAX] = 0
        m.regs[x.RDX] = 0
        m.keep_rdx = True

    def h_errnew(self, m):
        self.logged_errors.append(m.memory.read(m.regs[x.RDI], 2))

    def call_dist(self, req_usd, vault_equity, max_dist, vault_wd, comm_bits, followers, leader_wd=10**15):
        mem = self.memory
        mem.reset(0x8000)
        sret = x.HEAP_BASE + 0x100
        vault = x.HEAP_BASE + 0x300
        ctx = x.HEAP_BASE + 0x500
        ch = x.HEAP_BASE + 0x1000
        self.dmap_buf = x.HEAP_BASE + 0x2000
        self.slot_cursor = x.HEAP_BASE + 0x2400
        self.dummy_leader_fol = x.HEAP_BASE + 0x2800
        fol_base = x.HEAP_BASE + 0x3000

        self.vault_bytes = bytes([0xAA] * 20)
        self.leader_bytes = bytes([0xBB] * 20)
        self.requested_usd = req_usd
        self.vault_equity = vault_equity
        self.max_distributable = max_dist
        self.vault_withdrawable = vault_wd
        self.leader_withdrawable = leader_wd
        self.debited = False
        self.distributed_usd = None
        self.residual_leader_debit = None
        self.residual_vault_credit = None
        self.iter_done = False
        self.iter_idx = 0
        self.loop_credit_parity = 0
        self.payout_transfers = []
        self.payout_comms = []
        self.non_pos_warnings = 0
        self.overflows = 0
        self.logged_errors = []
        self.dmap_slots = {}

        for off in range(0, 0xC0, 8):
            mem.write(vault + off, 8, 0)
        mem.write(vault + 0x58, 8, 8)  # non-null empty VecDeque ptr
        mem.write(vault + 0x70, 8, comm_bits)
        mem.put_bytes(vault + 0x8C, self.vault_bytes)
        mem.put_bytes(vault + 0xA0, self.leader_bytes)
        mem.write(ch + 0x4A8, 8, 0)
        mem.write(ctx, 8, ch)
        mem.write(ctx + 8, 8, 0)
        mem.write(ctx + 16, 8, 0)
        for off in range(0, 0x30, 8):
            mem.write(self.dummy_leader_fol + off, 8, 0)

        self.fol_ptrs = []
        for idx, (u_bytes, w_bits, entry_usd, net_dep) in enumerate(followers):
            base = fol_base + idx * 0x40
            mem.put_bytes(base, u_bytes)
            vptr = base + 0x18
            mem.write(vptr, 8, w_bits)
            mem.write(vptr + 8, 8, entry_usd & M64)
            mem.write(vptr + 16, 8, net_dep & M64)
            self.fol_ptrs.append((base, vptr))

        rdx_tag = 0 if req_usd is None else 1
        rcx_val = 0 if req_usd is None else req_usd
        try:
            ret = self.run(DIST, {x.RDI: sret, x.RSI: vault, x.RDX: rdx_tag, x.RCX: rcx_val, x.R8: ctx})
        except x.Panicked:
            # Read partially updated followers
            f_out = ";".join(
                f"{s64(mem.read(vp + 8, 8))}:{s64(mem.read(vp + 16, 8))}" for _, vp in self.fol_ptrs
            ) or "-"
            return ("panic", "-", "-", "-", "-", "-", "-", f_out)
        if ret != sret:
            raise x.EvidenceError("distribute sret mismatch")
        tag = mem.read(sret, 2)
        if tag != 0x1A2:
            return ("rejected", hex(tag), "-", "-", "-", "-", "-", "-")
        usd = self.distributed_usd
        total_comm = sum(self.payout_comms)
        if self.residual_vault_credit is not None:
            leader_residual = self.residual_vault_credit
        elif self.residual_leader_debit is not None:
            leader_residual = -self.residual_leader_debit
        elif self.logged_errors:
            # Leader had insufficient balance for positive r13 = total_ledger_change - usd;
            # compute residual from updated entries or avoid insufficient-leader in Rust-replayed rows.
            raise x.EvidenceError("unexpected leader insufficient balance in row")
        else:
            leader_residual = 0
        total_ledger = usd - leader_residual
        f_rows = []
        for (_, vp), tr, cm in zip(self.fol_ptrs, self.payout_transfers, self.payout_comms):
            f_rows.append(f"{s64(mem.read(vp + 8, 8))}:{s64(mem.read(vp + 16, 8))}:{tr}:{cm}")
        return (
            "ok", hex(tag), str(usd), str(total_ledger), str(total_comm),
            str(leader_residual), str(self.non_pos_warnings), ";".join(f_rows) or "-",
        )


def dist_addr(idx):
    return idx.to_bytes(20, "big")


def dist_cases():
    c0, c10, c25 = bits(0.0), bits(0.1), bits(0.25)
    u1, u2, u3 = dist_addr(1), dist_addr(2), dist_addr(3)
    # 1. Rejection gates
    for req in (0, 1, 9_999_999):
        yield req, 100_000_000, 100_000_000, 100_000_000, c10, []
    yield 10_000_000, 100_000_000, 9_999_999, 100_000_000, c10, []
    yield 50_000_000, 100_000_000, 49_999_999, 100_000_000, c10, []
    for eq in (0, -1, -100_000_000):
        yield 10_000_000, eq, 100_000_000, 100_000_000, c10, []
    # Close-all (None) rejections: mismatch 0x14, zero 0x12
    for eq, wd in ((100_000_000, 99_999_999), (100_000_000, 100_000_001), (-1, 0), (-50, 50), (0, 0)):
        yield None, eq, 100_000_000, wd, c10, []
    # Insufficient vault withdrawable balance -> 0x34
    for req, wd in ((10_000_000, 9_999_999), (50_000_000, 0), (50_000_000, 49_999_999)):
        yield req, 100_000_000, 100_000_000, wd, c10, []
    # Priority: below-min beats max_dist & zero equity & low balance
    yield 5_000_000, 0, 0, 0, c10, []
    # 2. Valid distributions (Some & None), 0..3 followers, various profit/loss/commission/residual regimes
    yield 10_000_000, 100_000_000, 10_000_000, 10_000_000, c10, []  # exact boundary: req == min == max_dist == withdrawable
    yield 10_000_000, 100_000_000, 100_000_000, 100_000_000, c10, []
    yield None, 10_000_000, 0, 10_000_000, c10, []
    yield None, 5_000_000, 0, 5_000_000, c10, [(u1, bits(1.0), 4_000_000, 4_000_000)]
    for comm in (c0, c10, c25):
        # Exact split (residual 0), positive profit
        yield 20_000_000, 100_000_000, 50_000_000, 50_000_000, comm, [
            (u1, bits(0.6), 50_000_000, 50_000_000),
            (u2, bits(0.4), 30_000_000, 30_000_000),
        ]
        # Loss case (basis_change > ledger_change -> commission 0)
        yield 20_000_000, 100_000_000, 50_000_000, 50_000_000, comm, [
            (u1, bits(0.5), 80_000_000, 80_000_000),
            (u2, bits(0.5), 70_000_000, 70_000_000),
        ]
        # Positive residual (weights sum < 1 -> vault credited residual)
        yield 30_000_000, 100_000_000, 50_000_000, 50_000_000, comm, [
            (u1, bits(0.3333333), 25_000_000, 25_000_000),
            (u2, bits(0.3333333), 25_000_000, 25_000_000),
            (u3, bits(0.3333333), 25_000_000, 25_000_000),
        ]
        # Negative residual (weights sum > 1 -> leader debited residual)
        yield 20_000_000, 100_000_000, 50_000_000, 50_000_000, comm, [
            (u1, bits(0.6), 40_000_000, 40_000_000),
            (u2, bits(0.5), 40_000_000, 40_000_000),
        ]
        # Close-all with full profit & basis drain
        yield None, 120_000_000, 0, 120_000_000, comm, [
            (u1, bits(0.75), 60_000_000, 60_000_000),
            (u2, bits(0.25), 30_000_000, 30_000_000),
        ]
    # Non-positive user_ledger_change warnings (weight 0, negative weight, NaN, inf)
    for bad_w in (bits(0.0), bits(-0.05), 0x7FF8000000000000, 0x7FF0000000000000, 0xFFF0000000000000):
        yield 10_000_000, 100_000_000, 50_000_000, 50_000_000, c10, [
            (u1, bad_w, 10_000_000, 5_000_000),
            (u2, bits(0.5), 10_000_000, 10_000_000),
        ]
    # Basis borrow saturation (fraction > 1 -> basis_change exceeds vault_entry_usd -> saturates to 0)
    yield 200_000_000, 100_000_000, 300_000_000, 250_000_000, c10, [
        (u1, bits(0.5), 10_000_000, 50_000_000),
        (u2, bits(0.5), 0, 0),
    ]
    # Mixed commission edge cases: NaN/inf commission, zero basis, huge profit
    for comm in (0x7FF8000000000000, 0x7FF0000000000000, bits(-0.1), bits(0.5), bits(1.0)):
        yield 25_000_000, 100_000_000, 100_000_000, 100_000_000, comm, [
            (u1, bits(0.5), 0, 100_000_000),
            (u2, bits(0.5), 5_000_000, -10_000_000),
        ]
    # Deterministic spread of 12 pseudo-random valid distributions
    rng = lcg(0x44A97B0)
    for _ in range(12):
        eq = 50_000_000 + (next(rng) % 500_000_000)
        req = 10_000_000 + (next(rng) % (eq - 10_000_000))
        w1 = (next(rng) % 1000) / 1000.0
        w2 = (next(rng) % 1000) / 1000.0
        e1 = next(rng) % 200_000_000
        e2 = next(rng) % 200_000_000
        n1 = (next(rng) % 200_000_000) - 50_000_000
        n2 = (next(rng) % 200_000_000) - 50_000_000
        comm = bits((next(rng) % 30) / 100.0)
        yield req, eq, eq, eq + 10_000_000, comm, [
            (u1, bits(w1), e1, n1),
            (u2, bits(w2), e2, n2),
        ]
    # 3. Panic on negative vault_entry_usd (first follower retains updates before second panics!)
    yield 20_000_000, 100_000_000, 50_000_000, 50_000_000, c10, [
        (u1, bits(0.5), 10_000_000, 10_000_000),
        (u2, bits(0.5), -1, 10_000_000),
    ]
    yield 10_000_000, 100_000_000, 50_000_000, 50_000_000, c10, [
        (u1, bits(0.25), -100, 0),
    ]


def dist_rows(image, patches=None, sink=None):
    rig = DistributeRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for req, eq, mdist, wd, comm_b, fols in dist_cases():
        out = rig.call_dist(req, eq, mdist, wd, comm_b, fols)
        fol_s = ";".join(f"{u.hex()}:{wb:#018x}:{e}:{n}" for u, wb, e, n in fols) or "-"
        yield "\t".join((
            "-" if req is None else str(req), str(eq), str(mdist), str(wd),
            f"{comm_b:#018x}", fol_s, *out,
        ))


DIST_CONTROLS = (
    (0x44A9ADB, 0x80, 0x81),  # min $10 USDC immediate low byte (0x989680 -> 0x989681)
    (0x44A9B2A, 0x76, 0x72),  # usd <= max_distributable (jbe -> jb)
    (0x44A9B77, 0x75, 0x74),  # close-all equity == withdrawable (jne -> je)
    (0x44A9B8F, 0x7E, 0x7F),  # vault_equity <= 0 (jle -> jg)
    (0x44A9C38, 0x73, 0x77),  # withdrawable >= usd (jae -> ja)
    (0x44AA146, 0x88, 0x89),  # negative vault_entry_usd panic (js -> jns)
    (0x44AA1DC, 0x8E, 0x8F),  # finite commission branch (jle -> jg)
    (0x44AA234, 0x8F, 0x8D),  # user_ledger_change > 0 warning skip (jg -> jge)
    (0x44AA3C9, 0x73, 0x72),  # unsigned borrow check on vault_entry_usd (jae -> jb)
    (0x44AA86F, 0x75, 0x74),  # residual sign branch (jne -> je)
)


# --------------------------------------------------------------------------- Vault::max_withdrawable (0x44abfb0)
MAXWD, MAXWD_END = 0x44ABFB0, 0x44AC60E
SLOT_PERPS_TOT, FN_PERPS_TOT = 0x64E6D20, 0x3BEB980
SLOT_MEMCMP, FN_MEMCMP = 0x64DFB50, 0x90000002
LAZY_PERPS_STATE = 0x64FDAF8
FN_ADDR_LOOKUP = 0x4716BE0
FN_DEQUE_BSEARCH = 0x45578E0

MAXWD_HEADER = "total_equity\tis_present\tshare_bits\tis_leader\tperps_withdrawable\tmax_withdrawable"


class MaxWithdrawableRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset({FN_DEQUE_BSEARCH})
        self.memory.statics[SLOT_DIST_OVERFLOW] = FN_DIST_OVERFLOW
        self.memory.statics[SLOT_PERPS_TOT] = FN_PERPS_TOT
        self.memory.statics[SLOT_DIST_LAZY] = FN_DIST_LAZY
        self.memory.statics[SLOT_DIST_UNWRAP] = FN_DIST_UNWRAP
        self.memory.statics[SLOT_MEMCMP] = FN_MEMCMP
        self.memory.statics[LAZY_PERPS_STATE] = 0
        self.slots = {
            FN_DIST_OVERFLOW: self.h_overflow,
            FN_PERPS_TOT: self.h_perps_tot,
            FN_DIST_LAZY: self.h_noop,
            FN_DIST_UNWRAP: self.h_panic,
            FN_MEMCMP: self.h_memcmp,
        }
        self.calls = {
            FN_DIST_AMT: self.h_amount,
            FN_ADDR_LOOKUP: self.h_addr_lookup,
        }

    def h_noop(self, m):
        pass

    def h_overflow(self, m):
        self.overflows += 1

    def h_panic(self, m):
        raise x.Panicked("max_withdrawable_panic")

    def h_amount(self, m):
        m.regs[x.RAX] = self.total_equity & M64

    def h_addr_lookup(self, m):
        m.regs[x.RAX] = x.HEAP_BASE + 0x2000

    def h_perps_tot(self, m):
        sret = m.regs[x.RDI]
        m.memory.write(sret, 8, self.perps_withdrawable & M64)
        for off in range(8, 32, 8):
            m.memory.write(sret + off, 8, 0)
        m.regs[x.RAX] = sret

    def h_memcmp(self, m):
        a = m.memory.bytes_at(m.regs[x.RDI], m.regs[x.RDX])
        b = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = (0 if a == b else (-1 if a < b else 1)) & M64

    def call_max_wd(self, total_equity, is_present, share_bits, is_leader, perps_wd):
        mem = self.memory
        mem.reset(0x4000)
        vault = x.HEAP_BASE + 0x100
        user = x.HEAP_BASE + 0x300
        ctx = x.HEAP_BASE + 0x400
        perps = x.HEAP_BASE + 0x500
        deq_buf = x.HEAP_BASE + 0x1000

        vault_bytes = bytes([0xAA] * 20)
        leader_bytes = bytes([0xBB] * 20)
        follower_bytes = bytes([0xCC] * 20)
        other_bytes = bytes([0xDD] * 20)
        user_bytes = leader_bytes if is_leader else follower_bytes

        for off in range(0, 0xC0, 8):
            mem.write(vault + off, 8, 0)
        mem.put_bytes(vault + 0x8C, vault_bytes)
        mem.put_bytes(vault + 0xA0, leader_bytes)
        mem.put_bytes(user, user_bytes)
        mem.write(ctx, 8, perps)

        # Populate VecDeque of 72-byte entries: [0..20] key, [0x18] f64 share_fraction
        entries = sorted([(other_bytes, bits(0.25)), (user_bytes, share_bits)]) if is_present else [(other_bytes, bits(0.25))]
        for idx, (kbytes, sbits) in enumerate(entries):
            eptr = deq_buf + idx * 72
            mem.put_bytes(eptr, kbytes)
            mem.write(eptr + 0x18, 8, sbits)
        mem.write(vault + 0x50, 8, 4)  # cap != i64::MIN -> VecDeque form
        mem.write(vault + 0x58, 8, deq_buf)
        mem.write(vault + 0x60, 8, 0)  # head
        mem.write(vault + 0x68, 8, len(entries))

        self.total_equity = total_equity
        self.perps_withdrawable = perps_wd
        self.overflows = 0
        return self.run(MAXWD, {x.RDI: vault, x.RSI: ctx, x.RDX: user})


def maxwd_cases():
    big = (1 << 63) - 1
    # Absent user (leader & follower)
    for eq in (0, 100_000_000, 1_000_000_000):
        for ldr in (0, 1):
            yield eq, 0, bits(0.5), ldr, big
    # Non-leader & leader across equity/share/special float boundaries
    for ldr in (0, 1):
        for eq in (-200_000_001, -2, 0, 1, 2, 100_000_000, 150_000_000, 500_000_000, 10_000_000_000, big):
            for s in (bits(0.0), bits(0.05), bits(0.5), bits(1.0), bits(-1.0), bits(1.7976931348623157e308), 0x7FF8000000000000):
                if eq in (-2, 1, 2) and s not in (bits(-1.0), bits(0.5), bits(1.7976931348623157e308), 0x7FF8000000000000):
                    continue
                if eq == big and s not in (bits(0.05), bits(0.5), bits(1.0)):
                    continue
                yield eq, 1, s, ldr, big
    # Leader ratio_keep > $100 floor (follower_equity * 0.05/0.95 > 100_000_000 when follower_equity > 1.9e9)
    for eq, share in ((5_000_000_000, 0.2), (5_000_000_000, 0.05), (5_000_000_000, 0.06), (10_000_000_000, 0.1)):
        yield eq, 1, bits(share), 1, big
    # Perps withdrawable cap binding (< uncapped), zero, and negative
    for p_wd in (-500, 0, 1, 25_000_000, 100_000_000):
        yield 500_000_000, 1, bits(0.5), 0, p_wd
        yield 500_000_000, 1, bits(0.8), 1, p_wd


def maxwd_rows(image, patches=None, sink=None):
    rig = MaxWithdrawableRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for case in maxwd_cases():
        got = rig.call_max_wd(*case)
        yield "\t".join((str(case[0]), str(case[1]), f"{case[2]:#018x}", str(case[3]), str(case[4]), str(got)))


MAXWD_CONTROLS = (
    (0x44AC339, 0x85, 0x84),  # VecDeque binary_search Ok/Err check (jne -> je)
    (0x44AC3B3, 0x7F, 0x7E),  # finite product branch (jg -> jle)
    (0x44AC444, 0x85, 0x84),  # is_leader 20-byte SIMD check (jne -> je)
    (0x44AC4C7, 0x00, 0x01),  # leader $100 floor constant low byte (0x5f5e100 -> 0x5f5e101)
    (0x44AC4CD, 0x4D, 0x4C),  # max(ratio_keep, $100) cmovge -> cmovl
    (0x44AC542, 0x4C, 0x4F),  # min(amount, perps_wd) cmovl -> cmovg
    (0x44AC54B, 0x4F, 0x4E),  # max(0, rbx) cmovg -> cmovle
)


# --------------------------------------------------------------------------- Protected/liquidator vault sets
SET_A, SET_A_END = 0x421A3C0, 0x421A51B
SET_B, SET_B_END = 0x421A520, 0x421A67B
SET_HEADER = "address\tin_set"

PROTECTED_A_ADDRS = (
    bytes.fromhex("2e3d94f0562703b25c83308a05046ddaf9a8dd14"),
    bytes.fromhex("b0a55f13d22f66e6d495ac98113841b2326e9540"),
    bytes.fromhex("5e177e5e39c0f4e421f5865a6d8beed8d921cb70"),
    bytes.fromhex("2ed5c4484ea3ff8b57d5f2fb152a40d9f2b68308"),
    bytes.fromhex("6a8750a4cccffdb394a7bbe9d4d0dcef23fb1417"),
    bytes.fromhex("d0761c281945ec084d324415bb0606be2c8df382"),
    bytes.fromhex("cbf4dfba8cdf9558e81553b08f0d7c910b8c4e90"),
    bytes.fromhex("4fbe634d3328b1d56f105b887ed25dcb2c71b88d"),
)

PROTECTED_B_ADDRS = (
    bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"),
    bytes.fromhex("31ca8395cf837de08b24da3f660e77761dfb974b"),
    bytes.fromhex("768484f7e2ebb675c57838366c02ae99ba2a9b08"),
    bytes.fromhex("c64cc00b46101bd40aa1c3121195e85c0b0918d8"),
    bytes.fromhex("07bed5c08306e026797e5ea93c293abc5673c2ad"),
    bytes.fromhex("93e2551d821dda1080a372f0b04b86468320333d"),
    bytes.fromhex("a15099a30bbf2e68942d6f4c43d70d04faea0ba0" if False else "a15099a30bbf2e68942d6f4c43d70d04faeab0a0"),
    bytes.fromhex("dfc24b077bc1425ad1dea75bcb6f8158e10df303"),
)


def make_set_rows(entry, members, other_members):
    def _rows(image, patches=None, sink=None):
        machine = x.Machine(image, patches)
        if sink is not None:
            sink.append(machine)
        probes = list(members) + list(other_members) + [bytes(20), bytes([0xFF] * 20)]
        # Flip 1 bit in every byte position of first and last member
        for base in (members[0], members[-1]):
            for pos in range(20):
                b = bytearray(base)
                b[pos] ^= 0x01
                probes.append(bytes(b))
        addr_ptr = x.HEAP_BASE + 0x100
        for p in probes:
            machine.memory.reset(0x200)
            machine.memory.put_bytes(addr_ptr, p)
            got = machine.run(entry, {x.RDI: addr_ptr}) & 0xFF
            if got not in (0, 1):
                raise x.EvidenceError("non-bool set result %#x" % got)
            yield f"{p.hex()}\t{got}"
    return _rows


SET_A_CONTROLS = (
    (0x421A3EA, 0x84, 0x85),
    (0x421A417, 0x84, 0x85),
    (0x421A444, 0x84, 0x85),
    (0x421A471, 0x84, 0x85),
    (0x421A49D, 0x74, 0x75),
    (0x421A4C6, 0x74, 0x75),
    (0x421A4EF, 0x74, 0x75),
)

SET_B_CONTROLS = (
    (0x421A54A, 0x84, 0x85),
    (0x421A577, 0x84, 0x85),
    (0x421A5A4, 0x84, 0x85),
    (0x421A5D1, 0x84, 0x85),
    (0x421A5FD, 0x74, 0x75),
    (0x421A626, 0x74, 0x75),
    (0x421A64F, 0x74, 0x75),
)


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


EXPECTED_OFFLINE_LOG_EXACT = ['checked_ratio: 3121 rows, 38/38 reachable insns, 9 controls (0x14ca350..0x14ca3e4)', 'vault_new: 189 rows, 233/233 reachable insns, 10 controls (0x44ae320..0x44ae805)', 'share_split: 226 rows, 905/954 reachable insns, 12 controls (0x44af2f0..0x44b04b6)', 'distribute: 61 rows, 535/1130 reachable insns, 10 controls (0x44a97b0..0x44aad40)', 'max_withdrawable: 134 rows, 147/382 reachable insns, 7 controls (0x44abfb0..0x44ac60e)', 'protected_vault_set_a: 58 rows, 66/66 reachable insns, 7 controls (0x421a3c0..0x421a51b)', 'protected_vault_set_b: 58 rows, 66/66 reachable insns, 7 controls (0x421a520..0x421a67b)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
        ("distribute", DIST, DIST_END, DIST_HEADER, dist_rows, DIST_CONTROLS, "distribute_115.tsv", DIST_UNWIND_START, None),
        ("max_withdrawable", MAXWD, MAXWD_END, MAXWD_HEADER, maxwd_rows, MAXWD_CONTROLS, "max_withdrawable_115.tsv", None, None),
        ("protected_vault_set_a", SET_A, SET_A_END, SET_HEADER, make_set_rows(SET_A, PROTECTED_A_ADDRS, PROTECTED_B_ADDRS), SET_A_CONTROLS, "protected_vault_set_a_115.tsv", None, None),
        ("protected_vault_set_b", SET_B, SET_B_END, SET_HEADER, make_set_rows(SET_B, PROTECTED_B_ADDRS, PROTECTED_A_ADDRS), SET_B_CONTROLS, "protected_vault_set_b_115.tsv", None, None),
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
