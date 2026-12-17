#!/usr/bin/env python3
"""RE-008 #3928: order node #115's block height / consensus_time stores against the staking dispatch.

Static only. The ELF is read and authenticated; every fact below is re-derived from its bytes, FDE extents and
decoded instructions. The binary is never executed. The Image and reference census come from the landed packet
RE-008-node115-link-staking-second-write-exits/verify.py (imported, not copied). The staking writer's call chain and
the no-catch unwind out of 0x5a04e40 are established there and in RE-008-node115-panic-exit-paths; this packet adds the
ordering of the height/consensus_time stores relative to the action dispatch, and shows they target apply's output
buffer rather than the live engine record at runner+0xb00.

    python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py            # check vs records.json
    python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py --write    # rewrite records.json
"""

import argparse
import importlib.util
import json
import sys
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py"
spec = importlib.util.spec_from_file_location("link_staking_exits", SOURCE)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_REG_RSP  # noqa: E402

RECORDS = HERE / "records.json"
ELF = ROOT / "artifacts/node/115/hl-node"

APPLY = 0x5A04E40      # block-apply body: reads live record, builds new summary in the caller's output buffer
LAYOUT_A = 0x5A07EC0   # layout-A step (also writes to its own output buffer)
STAKING = 0x54897E0    # action dispatch that reaches the link-staking writer
BRIDGE = 0x56185E0     # tiny wrapper that forwards the caller's output buffer into APPLY
SERIAL = 0x59EC200     # serial apply wrapper (the writer 0x4fcac10 calls this)
RAYON = 0x5443930      # rayon StackJob closure: the parallel apply wrapper

# (va, mnemonic, operands) as Capstone prints them.
WITNESS = [
    # --- APPLY 0x5a04e40 -------------------------------------------------------------------------------------------
    (0x5A04E54, "mov", "r12, rsi"),                              # r12 = engine (runner+0x6b0)
    (0x5A04E57, "mov", "qword ptr [rsp + 0x1b0], rdi"),          # [rsp+0x1b0] = output pointer (1st arg)
    (0x5A04EBB, "mov", "rcx, qword ptr [r12 + 0x450]"),          # read live record pointer = [runner+0xb00]
    (0x5A04ED7, "mov", "r8, qword ptr [rcx + 0x28]"),            # read live height (read-only)
    (0x5A04F5F, "lea", "rax, [r12 + 0x450]"),                    # &engine.record_slot
    (0x5A04F67, "mov", "qword ptr [rsp + 0xe8], rax"),
    (0x5A055A0, "lea", "rdi, [rsp + 0x160]"),                    # staking output buffer
    (0x5A055A8, "mov", "rsi, qword ptr [rsp + 0xe8]"),           # &engine.record_slot
    (0x5A055B0, "call", "0x54897e0"),                            # ACTION DISPATCH (-> staking writer)
    (0x5A05FC9, "call", "0x5a07ec0"),                            # layout-A step, after staking
    (0x5A06001, "mov", "rax, qword ptr [rsp + 0x1b0]"),          # rax = output pointer
    (0x5A06020, "mov", "rcx, qword ptr [rsp + 0x270]"),
    (0x5A06028, "mov", "qword ptr [rax + 0x28], rcx"),           # NEW height -> output buffer
    (0x5A06050, "movups", "xmm3, xmmword ptr [rsp + 0x190]"),
    (0x5A06064, "movups", "xmmword ptr [rax + 0x60], xmm3"),     # NEW consensus_time (+0x60/+0x68) -> output buffer
    # --- LAYOUT_A 0x5a07ec0 ----------------------------------------------------------------------------------------
    (0x5A07ED4, "mov", "rbx, rdi"),                              # rbx = output pointer
    (0x5A07ED7, "mov", "rsi, qword ptr [rsi + 0x450]"),          # read live record pointer
    (0x5A07EDE, "mov", "r15, qword ptr [rsi + 0x28]"),           # read live height (read-only)
    (0x5A083EE, "movups", "xmmword ptr [rbx + 0x60], xmm0"),     # consensus_time -> output buffer
    (0x5A08506, "movups", "xmmword ptr [rbx + 0x60], xmm0"),     # (second layout-A branch)
    # --- STAKING entry 0x54897e0 ------------------------------------------------------------------------------------
    (0x54897FB, "mov", "r12, qword ptr [rsi]"),                  # r12 = [&engine.record_slot] = live record
    (0x548981D, "mov", "qword ptr [rsp + 0x520], rdi"),          # staking output buffer saved
    (0x5489EA6, "call", "0x5605ee0"),                            # first edge of the staking-writer chain
    # --- BRIDGE 0x56185e0 -------------------------------------------------------------------------------------------
    (0x5618624, "mov", "rsi, qword ptr [rsi + 0x20]"),
    (0x5618630, "call", "0x5a04e40"),
    # --- SERIAL wrapper 0x59ec200 ----------------------------------------------------------------------------------
    (0x59EC24F, "mov", "rax, qword ptr [rcx + 0x30]"),          # [env+0x30]
    (0x59EC253, "mov", "qword ptr [rsp + 0xc0], rax"),          #   spilled to [rsp+0xc0]
    (0x59EC27F, "mov", "r13, qword ptr [rcx + 0x50]"),          # r13 = engine
    (0x59EC29B, "lea", "rdi, [rsp + 0x2c0]"),                    # apply output buffer (local stack)
    (0x59EC2A8, "call", "0x56185e0"),                            # apply
    (0x59EC2B4, "mov", "rax, qword ptr [r13 + 0x450]"),          # read live record pointer, post-apply
    (0x59EC2BB, "mov", "rbx, qword ptr [rax + 0x28]"),           # read height
    (0x59ECC4D, "mov", "r13, qword ptr [rsp + 0xc0]"),          # r13 = [env+0x30] (r13 no longer the engine)
    (0x59ECC63, "lea", "r12, [r13 + 8]"),                        # copy source = [env+0x30]+8
    (0x59ECC67, "lea", "rbp, [rsp + 0x48]"),                     # copy destination = stack rsp+0x48
    (0x59ECD28, "mov", "rcx, qword ptr [r12 + 0x70]"),
    (0x59ECD2D, "mov", "qword ptr [rbp + 0x70], rcx"),           # staging copy into the stack (not the engine)
    (0x59ECD72, "movups", "xmmword ptr [rbp], xmm0"),
    (0x59ECD76, "mov", "rcx, r13"),
    (0x59ECD79, "movabs", "r13, 0x8000000000000000"),
    (0x59ECD83, "mov", "qword ptr [rcx], r13"),                  # source Option set to the 0x8000000000000000 niche
    # --- RAYON closure 0x5443930 ------------------------------------------------------------------------------------
    (0x5443987, "mov", "rbp, qword ptr [rsi + 0x50]"),          # rbp = engine
    (0x54439A2, "lea", "rdi, [rsp + 0x2b8]"),                    # apply output buffer (local stack)
    (0x54439AD, "call", "0x56185e0"),                            # apply
    (0x54439B2, "lea", "r13, [rbp + 0x450]"),                    # r13 = &engine.record_slot
    (0x54439B9, "mov", "rax, qword ptr [rbp + 0x450]"),          # read live record pointer, post-apply
    (0x54439C0, "mov", "rbx, qword ptr [rax + 0x28]"),           # read height
]

# Numeric/linear order of the four apply sites, smallest first.
APPLY_ORDER = [0x5A055B0, 0x5A05FC9, 0x5A06028, 0x5A06064]


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def h(x):
    return f"{x:#x}"


def ins_at(img, va):
    f = img.fde_at(va)
    require(f is not None and f['start'] in img.by_start, f"no FDE covers {va:#x}")
    require(img.decoded_to_end(f['start']), f"linear decode stops early in {f['start']:#x}")
    for i in img.insns(f['start']):
        if i.address == va:
            return i
    raise ValueError(f"{va:#x} is not an instruction boundary")


def witness(img, rows):
    for va, mn, ops in rows:
        i = ins_at(img, va)
        require((i.mnemonic, i.op_str) == (mn, ops), f"{va:#x}: {i.mnemonic} {i.op_str} != {mn} {ops}")
    return len(rows)


def fde_of(img, va):
    return img.fde_at(va)['start']


def mem_stores(img, fn, disps):
    """Every mov-family store in fn to [base+disp] with disp in disps and base a GP reg (not rsp/rip).

    A store is a mov/movups/movaps/movdqu/movdqa/movq/movsd/movss whose first operand is the memory destination.
    (Capstone's per-operand write flag is unreliable for SSE moves in this build, so position is used instead.)
    """
    out = []
    for i in img.insns(fn):
        if not i.mnemonic.startswith('mov') or i.mnemonic in ('movzx', 'movsx', 'movsxd'):
            continue
        if not i.operands:
            continue
        op = i.operands[0]
        if op.type != X86_OP_MEM:
            continue
        if op.mem.base in (0, X86_REG_RSP, X86_REG_RIP) or op.mem.index != 0:
            continue
        if op.mem.disp in disps:
            out.append((i.address, op.mem.disp, i.reg_name(op.mem.base)))
    return sorted(out)


def no_write(img, fn, lo, hi, reg):
    subs = {'rax': {'rax', 'eax', 'ax', 'al', 'ah'}}[reg]
    for i in img.insns(fn):
        if lo < i.address <= hi:
            require(not ({i.reg_name(r) for r in i.regs_access()[1]} & subs), f"{reg} written at {i.address:#x}")


def straight_line(img, fn, lo, hi):
    """No ret, and every jmp target stays inside (lo, hi], across [lo, hi): the block falls through from lo to hi."""
    for i in img.insns(fn):
        if lo <= i.address < hi:
            require(i.mnemonic != 'ret', f"ret at {i.address:#x} in [{lo:#x},{hi:#x})")
            if i.mnemonic == 'jmp':
                t = img.control_target(i)
                require(t[0] == 'direct' and lo < t[1] <= hi, f"jmp at {i.address:#x} leaves [{lo:#x},{hi:#x}] -> {t}")


NORETURN = {L.UNWIND_RESUME, *L.PANIC, *L.NOUNWIND, *L.ALLOC_FAIL}
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")


class CFG:
    """Instruction-level CFG of one FDE: fall-through, direct jumps and branches, and call -> landing-pad edges from
    the LSDA call-site table. Calls fall through unless the target is a known non-returning function (panic,
    allocation failure, _Unwind_Resume). ret, ud2, hlt and jumps that leave the FDE end a path."""

    def __init__(self, img, fn):
        f = img.func(fn)
        require(img.decoded_to_end(fn), f"linear decode stops early in {fn:#x}")
        ins = img.insns(fn)
        self.fn = fn
        self.ins = {i.address: i for i in ins}
        order = [i.address for i in ins]
        rows = img.lsda_rows(f) or []
        self.succ = {a: [] for a in order}
        for k, i in enumerate(ins):
            a, m = i.address, i.mnemonic
            nxt = order[k + 1] if k + 1 < len(order) else None
            if m in ("ret", "ud2", "hlt", "int3"):
                continue
            if m == "jmp":
                t = img.control_target(i)
                require(t[0] != "reg", f"indirect jmp at {a:#x}")
                if t[0] == "direct" and f["start"] <= t[1] < f["end"]:
                    require(t[1] in self.ins, f"jmp into an instruction at {a:#x}")
                    self.succ[a].append(t[1])
                continue
            if m.startswith("j") or m.startswith("loop"):
                t = img.control_target(i)
                require(t[0] == "direct" and t[1] in self.ins, f"branch at {a:#x} leaves the FDE")
                self.succ[a].append(t[1])
            noreturn = m == "call" and img.control_target(i)[:2] in {("direct", t) for t in NORETURN}
            if nxt is not None and not noreturn:
                self.succ[a].append(nxt)
            if m == "call":
                for st, en, lp, _, _ in rows:
                    if lp and st <= a + i.size - 1 < en:
                        require(lp in self.ins, f"landing pad {lp:#x} is not an instruction")
                        self.succ[a].append(lp)
        self.pred = {a: [] for a in order}
        for a, ss in self.succ.items():
            for s in ss:
                self.pred[s].append(a)

    def reach(self, start, avoid=frozenset()):
        if start in avoid:
            return set()
        seen, todo = {start}, deque([start])
        while todo:
            for s in self.succ[todo.popleft()]:
                if s not in seen and s not in avoid:
                    seen.add(s)
                    todo.append(s)
        return seen

    def dominates(self, a, b):
        return b in self.reach(self.fn) and b not in self.reach(self.fn, {a})


def writes(i):
    out = {L.REG64.get(i.reg_name(r), i.reg_name(r)) for r in i.regs_access()[1]}
    if i.mnemonic == "call":
        out |= set(CALLER_SAVED)
    return out - {"rflags", "rip"}


def reaching_defs(cfg, reg, at):
    """Instructions whose write of `reg` reaches `at` ('entry' if some path from the FDE entry has none)."""
    found, seen, todo = set(), set(), deque(cfg.pred[at])
    while todo:
        p = todo.popleft()
        if p in seen:
            continue
        seen.add(p)
        if reg in writes(cfg.ins[p]):
            found.add(p)
            continue
        if p == cfg.fn:
            found.add("entry")
        todo.extend(cfg.pred[p])
    return found


def serial_staging(img):
    """The serial wrapper's 0x78-byte store block 0x59ecd28..0x59ecd72 writes a stack buffer, not the engine."""
    ser = CFG(img, SERIAL)
    defs = {reg: reaching_defs(ser, reg, va) for reg, va in
            (("rbp", 0x59ECD2D), ("r12", 0x59ECD28), ("r13", 0x59ECC63), ("rcx", 0x59ECD83))}
    want = {"rbp": {0x59ECC67}, "r12": {0x59ECC63}, "r13": {0x59ECC4D}, "rcx": {0x59ECD76}}
    require(defs == want, f"serial staging reaching definitions {({k: sorted(map(str, v)) for k, v in defs.items()})}")
    require(ser.dominates(0x59ECC67, 0x59ECD2D), "0x59ecc67 does not dominate 0x59ecd2d")
    # No store in the wrapper goes through a +0x450 displacement from a non-stack base (no slot write at all).
    slot = [h(i.address) for i in img.insns(SERIAL) if i.operands and i.operands[0].type == X86_OP_MEM
            and i.mnemonic not in ("cmp", "test", "lea", "call", "jmp", "push", "nop", "bt")
            and i.operands[0].mem.disp == 0x450 and i.operands[0].mem.base not in (0, X86_REG_RIP, X86_REG_RSP)]
    require(not slot, f"serial wrapper stores through +0x450: {slot}")
    return {"rbp_reaching_definitions_at_0x59ecd2d": [h(a) for a in sorted(defs["rbp"])],
            "copy_destination": "rbp = rsp+0x48 (0x59ecc67, dominates the block): a stack buffer, 0x78 bytes",
            "copy_source": "r12 = [rsp+0xc0]+8, [rsp+0xc0] = [env+0x30] (0x59ec24f, 0x59ec253, 0x59ecc4d, 0x59ecc63)",
            "after_copy": "0x59ecd83 stores 0x8000000000000000 through rcx = the old r13 = [env+0x30]"}


def call_target(img, va):
    t = img.control_target(ins_at(img, va))
    require(t[0] == 'direct', f"{va:#x} is not a direct call")
    return t[1]


def analyse(img):
    n = witness(img, WITNESS)

    # All four apply sites live in APPLY, and their linear (= numeric) order is staking < layoutA < +0x28 < +0x60.
    for va in APPLY_ORDER:
        require(fde_of(img, va) == APPLY, f"{va:#x} not in apply body {APPLY:#x}")
    require(APPLY_ORDER == sorted(APPLY_ORDER), "apply order not monotonic")

    # The height/consensus_time store block is straight-line fall-through (no ret / no out-of-range jmp inside it).
    straight_line(img, APPLY, 0x5A05FCE, 0x5A06068)
    # The staking call and the layout-A call are each covered by a non-catch (cleanup/none) LSDA row, so a panic in
    # either unwinds out of the apply body without ever reaching the later height/consensus_time stores.
    rows = {}
    for site in (0x5A055B0, 0x5A05FC9):
        row = img.row_class(img.func(APPLY), site + ins_at(img, site).size)
        require(row[0] in ('cleanup', 'none'), f"call {site:#x} row {row} is a catch")
        rows[h(site)] = [row[0], h(row[1])]

    # The only non-stack stores to +0x28/+0x60/+0x68 in the apply body are the two output-buffer writes, base rax.
    stores = mem_stores(img, APPLY, {0x28, 0x60, 0x68})
    require(stores == [(0x5A06028, 0x28, 'rax'), (0x5A06064, 0x60, 'rax')], f"apply record-offset stores {stores}")
    # rax is the output pointer (loaded at 0x5a06001) and is not rewritten before the consensus_time store.
    no_write(img, APPLY, 0x5A06001, 0x5A06064, 'rax')

    # Layout-A writes consensus_time only to its own output buffer rbx (= rdi), base rbx.
    la = mem_stores(img, LAYOUT_A, {0x60})
    require(la == [(0x5A083EE, 0x60, 'rbx'), (0x5A08506, 0x60, 'rbx')], f"layout-A +0x60 stores {la}")

    # Edges of the staking-writer chain this packet relies on (the rest is in the link-staking packet).
    edges = {"apply->staking@0x5a055b0": h(call_target(img, 0x5A055B0)),
             "staking->0x5605ee0@0x5489ea6": h(call_target(img, 0x5489EA6)),
             "serial->bridge@0x59ec2a8": h(call_target(img, 0x59EC2A8)),
             "bridge->apply@0x5618630": h(call_target(img, 0x5618630)),
             "rayon->bridge@0x54439ad": h(call_target(img, 0x54439AD))}
    require(edges["apply->staking@0x5a055b0"] == h(STAKING), "apply->staking edge")
    require(edges["staking->0x5605ee0@0x5489ea6"] == "0x5605ee0", "staking->0x5605ee0 edge")
    require(edges["serial->bridge@0x59ec2a8"] == h(BRIDGE) and edges["bridge->apply@0x5618630"] == h(APPLY), "serial path")
    require(edges["rayon->bridge@0x54439ad"] == h(BRIDGE), "rayon path")

    # The serial wrapper's store block 0x59ecd28..0x59ecd72 targets a stack buffer (review fix, finding 3/6).
    staging = serial_staging(img)

    return {
        "target_sha256": L.PIN,
        "apply_body": h(APPLY),
        "witness_instructions": n,
        "apply_site_order": [h(x) for x in APPLY_ORDER],
        "apply_site_roles": {h(0x5A055B0): "call 0x54897e0 (action dispatch -> staking writer)",
                             h(0x5A05FC9): "call 0x5a07ec0 (layout-A step)",
                             h(0x5A06028): "store NEW height to output buffer [rax+0x28], rax=[rsp+0x1b0]=out ptr",
                             h(0x5A06064): "store NEW consensus_time to output buffer [rax+0x60] (+0x60/+0x68)"},
        "record_offset_stores_in_apply": [[h(a), h(d), r] for a, d, r in stores],
        "layout_a_consensus_time_stores": [[h(a), h(d), r] for a, d, r in la],
        "live_record_reads_readonly": [h(0x5A04EBB), h(0x5A04ED7), h(0x5A07ED7), h(0x5A07EDE)],
        "dispatch_call_rows_not_catch": rows,
        "staking_dispatch_arg_record_slot": {"lea_&record_slot": h(0x5A04F5F), "passed_rsi_at": h(0x5A055A8),
                                             "staking_loads_record": h(0x54897FB)},
        "edges": edges,
        "serial_staging": staging,
        "apply_call_sites": {"serial_0x59ec200": h(0x59EC2A8), "rayon_0x5443930": h(0x54439AD)},
    }


def controls(img, base):
    data = bytearray(img.data)

    def patched(edits):
        d = bytearray(data)
        for va, new in edits:
            o = img.off(va)
            d[o:o + len(new)] = new
        return d

    # Redirect the apply->staking call to self: breaks the edge check.
    rel_self = (STAKING - STAKING) & 0xFFFFFFFF  # noqa: F841 (documentation)
    rel_bad = (0x5A04E40 - (0x5A055B0 + 5)) & 0xFFFFFFFF
    # Change height-store displacement 0x28 -> 0x20.
    hs = ins_at(img, 0x5A06028)
    hs_k = bytes(hs.bytes).find(b"\x28")
    cases = {
        "height_store_disp_0x28_to_0x20_at_0x5a06028": patched([(0x5A06028 + hs_k, b"\x20")]),
        "out_ptr_load_slot_changed_at_0x5a06001": patched([(0x5A06001 + 3, (0x1B8).to_bytes(4, 'little'))]),
        "apply_staking_call_retargeted_at_0x5a055b0": patched([(0x5A055B1, rel_bad.to_bytes(4, 'little'))]),
        "layout_a_call_nopped_at_0x5a05fc9": patched([(0x5A05FC9, b"\x90" * 5)]),
        "staking_first_edge_retargeted_at_0x5489ea6": patched([(0x5489EA7, ((0x5A04E40 - (0x5489EA6 + 5)) & 0xFFFFFFFF).to_bytes(4, 'little'))]),
        "staging_base_nopped_at_0x59ecc67": patched([(0x59ECC67, b"\x90" * 5)]),
        "rbp_redefined_in_staging_loop_at_0x59ecd1e": patched([(0x59ECD1E, b"\x48\x89\xc5\x90")]),
    }
    out = {}
    for name, d in cases.items():
        try:
            got = analyse(L.Image(bytes(d), check_digest=False))
            changed = sorted(k for k in base if got.get(k) != base[k])
            out[name] = "changed: " + ",".join(changed) if changed else "UNDETECTED"
        except Exception as e:  # noqa: BLE001
            out[name] = "rejected: " + str(e).splitlines()[0][:100]
    flip = bytearray(data)
    flip[img.off(0x5A06028)] ^= 1
    try:
        L.Image(bytes(flip))
        out["digest_flip"] = "UNDETECTED"
    except ValueError as e:
        out["digest_flip"] = "rejected: " + str(e)
    require(not any(v == "UNDETECTED" for v in out.values()), f"control not detected {out}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = L.Image(ELF.read_bytes())
    res = analyse(img)
    res["controls"] = controls(img, dict(res))
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    want = json.loads(RECORDS.read_text())
    require(want == res, "records.json differs from the recomputed result")
    print(f"ok: apply {h(APPLY)} order staking<layoutA<height<consensus_time "
          f"({' < '.join(res['apply_site_order'])}); height/consensus_time stores target the output buffer, not "
          f"[runner+0xb00]; {len(res['controls'])} controls detected")
    return 0


if __name__ == '__main__':
    sys.exit(main())
