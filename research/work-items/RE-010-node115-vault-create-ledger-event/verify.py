#!/usr/bin/env python3
"""RE-010 #3925 #115: which ledger event the create-vault bodies record, and what Vault::new (0x44ae320) does
with the move core's vaultDeposit.

Review correction: the vaultCreate `fee` (+0x10) is 10000.0 on the path where the flag byte that is also
Vault::new's r8 is zero (the path that charges 0x2540be400), and 0.0 when it is non-zero. The first version ran
only the non-zero path's tail and called the fee a constant 0.0.

Review correction 2: the flag test compares the whole byte with zero. `static.fee_branch` records each test
instruction and its `je`, and `flag_test_runs` runs those two real instructions for all 256 byte values: only 0
reaches the flag-0 side (2 and 0x80 included in the non-zero side).

Review correction 3: the flag byte's domain on #115 is {0}. `static.flag_domain` records the reference census
(each body has one caller, a wrapper, and each wrapper one caller) and, for every chain, the static reaching
definition from the outer function's `mov byte [rsp+7],0` through closure +0x88, the wrapper's pass-through and the
body's entry read to the byte its flag test reads. The non-zero (fee 0.0) tail is unreachable in #115.

Review correction 4: stores are decoded from the opcode, not only from Capstone's write flag (which 5.0.7 leaves
unset on movups/movupd destinations), and frame writes through registers come from a CFG dataflow of frame
addresses (`frame_writes`), not a straight-line scan that stopped at the first branch.

Review correction 6: frame addresses that reach a callee or memory come from the frame flow (`frame_escapes`:
argument registers and pushed arguments at calls, the frame qwords those callees can read, and stores of frame
addresses), not from `lea r,[rsp+d]` alone, which missed addresses derived from a frame register.

Static reads plus interpretation of the real #115 bytes with tools/x86_115.py. The target is never executed.
`--write` regenerates records.json; the default mode recomputes everything and requires equality.
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import (Halt, Machine, decode, load_image, MARK_BASE, POISON, STACK_TOP, HEAP_BASE,  # noqa: E402
                     RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R12)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOP = (1 << 64) - 1
NICHE = 1 << 63
EMPTY = NICHE + 0x19

VAULT_NEW, MOVE_CORE, SERIALIZER, HASH = 0x44AE320, 0x44AE810, 0x53D2FF0, 0x421DC00
DROP_DELTA, DROP_VAULT = 0x44E1250, 0x44E0B60
RECORD_SINK, DISCARD_SINK = 0x51FB310, 0x3FBB2A0
SLOT_NEW, SLOT_MOVE, SLOT_RECORD, SLOT_DISCARD = 0x64E7B90, 0x64E7BB0, 0x64EBC18, 0x64E6AD0
SLOT_ALLOC, SLOT_MEMCPY = 0x64DF480, 0x64DF508
SLOT_CHARGE_A, SLOT_CHARGE_B, CHARGE = 0x64E7170, 0x64E7918, 0x2540BE400
FEE_CONST, FEE = 0x459380, 10000.0                   # .rodata f64 the flag-0 path loads into the fee
FIELD_HELPERS = {0x509A2B0: "tag", 0x506D150: "address", 0x507EFC0: "f64", 0x5079EE0: "u64", 0x5B2C010: "close"}

# The three bodies that call Vault::new through slot 0x64e7b90. Frame offsets are rsp-relative at `entry`.
BODIES = {
    "inner_a": dict(start=0x559AC10, new_call=0x559B1B4, ctx_call=0x559BAAE, sink_call=0x559BAF2, slot=SLOT_RECORD,
                    entry=0x559B989, stop=0x559BAF8, state_at=0x08, amount_at=0xB8, key0_at=0x210, delta_at=0x140,
                    receiver=0x7C0, mode_at=0x170A, tag_add=0x559B9FF, copy_at=None,
                    flag_set=0x559B08E, flag_arg=0x559B18E, test=0x559B40E, fee_load=0x559B907, join=0x559B98D,
                    fee_store=0x559B9EC, fee_regs={}),
    "inner_b": dict(start=0x559E900, new_call=0x559EEA4, ctx_call=0x559F79E, sink_call=0x559F7FE, slot=SLOT_DISCARD,
                    entry=0x559F679, stop=0x559F804, state_at=0x08, amount_at=0xB8, key0_at=0x210, delta_at=0x268,
                    receiver=0xB9B, mode_at=0xB9A, tag_add=0x559F6EF, copy_at=0x100,
                    flag_set=0x559ED7E, flag_arg=0x559EE7E, test=0x559F0FE, fee_load=0x559F5F7, join=0x559F67D,
                    fee_store=0x559F6DC, fee_regs={}),
    "arm": dict(start=0x2C3D6A0, new_call=0x2C3DC3E, ctx_call=0x2C3E438, sink_call=0x2C3E498, slot=SLOT_DISCARD,
                entry=0x2C3E2FB, stop=0x2C3E49E, state_at=0x30, amount_at=0x88, key0_at=0x1E0, delta_at=0x258,
                receiver=0xB9B, mode_at=0xB9A, tag_add=0x2C3E38F, copy_at=0xB0,
                flag_set=0x2C3D722, flag_arg=0x2C3DC1B, test=0x2C3DEB3, fee_load=0x2C3E27F, join=0x2C3E31D,
                fee_store=0x2C3E37C, fee_regs={"rbp": "state"}),
}
# `entry` is the no-fee tail (`xorpd xmm0,xmm0`, or the arm's block holding it); `fee_load` is the flag-0 tail
# (`movsd xmm0,[0x459380]; jmp join`). The arm's flag-0 path addresses the state through rbp (0x2c3dfdc
# `cmp [rbp+0x7d0],0`, 0x2c3e275 `mov rdi,rbp`); its fee run enters with rbp = the state image, which the no-fee
# entry loads from [rsp+0x30] itself (0x2c3e300).
VAULT_AT = 0x90                                      # vault address in every body's frame

FRAME = STACK_TOP - 0x1000
BASE = HEAP_BASE + 0x10000                           # exchange state image
BUMP0 = HEAP_BASE + 0x100000
VAULT = bytes(range(0x41, 0x55))
CREATOR = bytes(range(0x71, 0x85))
TIME = bytes.fromhex("0123456789abcdef1a2b3c4d")
AMOUNTS = (0x2540BE400, 0x8000000000000401)          # 10,000 USDC; a u64 with the top bit set


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def h(value):
    return "%#x" % value


def f64_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pattern(tag, count):
    out, seed = b"", tag.encode()
    while len(out) < count:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return out[:count]


# ---------------------------------------------------------------- static facts
def insns(image, start, patches=None, detail=False):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = detail
    s, e = image.exact_fde(start)
    code = bytearray(image.blob[image.offset(s):image.offset(e)])
    for va, byte in (patches or {}).items():
        if s <= va < e:
            code[va - s] = byte
    out = list(md.disasm(bytes(code), s))
    require(out and out[-1].address + out[-1].size == e, "linear decode of %#x reaches its FDE end" % s)
    return s, e, out


def successors(body):
    """Intra-FDE successor map. Calls are assumed to return, which can only add paths."""
    succ, indirect = {}, []
    for ins in body:
        nxt, mn = ins.address + ins.size, ins.mnemonic
        if mn == "jmp":
            direct = ins.op_str.startswith("0x")
            succ[ins.address] = [int(ins.op_str, 16)] if direct else []
            if not direct:
                indirect.append(ins.address)
        elif mn.startswith("j"):
            succ[ins.address] = [int(ins.op_str, 16), nxt]
        elif mn in ("ret", "ud2"):
            succ[ins.address] = []
        else:
            succ[ins.address] = [nxt]
    return succ, indirect


def reach(succ, starts, blocked):
    seen, todo = set(), list(starts)
    while todo:
        at = todo.pop()
        if at in seen or at in blocked or at not in succ:
            continue
        seen.add(at)
        todo.extend(succ[at])
    return seen


def rip_target(ins):
    import capstone.x86 as x86
    mem = [op.mem for op in ins.operands if op.type == x86.X86_OP_MEM]
    require(len(mem) == 1 and ins.reg_name(mem[0].base) == "rip", "%#x addresses rip" % ins.address)
    return ins.address + ins.size + mem[0].disp


def writes(ins, reg_names):
    _, written = ins.regs_access()
    return any(ins.reg_name(r) in reg_names for r in written)


def fee_branch(image, name, patches=None):
    """Which tail each side of the flag test reaches, and where the flag byte comes from."""
    b = BODIES[name]
    s, e, body = insns(image, b["start"], patches, detail=True)
    by = {i.address: i for i in body}
    nxt = {i.address: body[n + 1].address for n, i in enumerate(body[:-1])}
    test, jcc = by[b["test"]], by[nxt[b["test"]]]
    if name == "arm":
        require((test.mnemonic, test.op_str) == ("cmp", "byte ptr [rsp + 0x18], 0"), "arm: flag test")
    else:
        require((test.mnemonic, test.op_str) == ("test", "r12b, r12b"), name + ": flag test")
    require(jcc.mnemonic == "je", name + ": je after the flag test")
    zero, nonzero = int(jcc.op_str, 16), nxt[jcc.address]
    load, jmp = by[b["fee_load"]], by[nxt[b["fee_load"]]]
    require(load.mnemonic == "movsd" and load.op_str.startswith("xmm0, qword ptr [rip")
            and rip_target(load) == FEE_CONST and jmp.mnemonic == "jmp" and int(jmp.op_str, 16) == b["join"],
            name + ": movsd xmm0,[0x459380] then jmp to the join")
    const = bytes(image.blob[image.offset(FEE_CONST):image.offset(FEE_CONST) + 8])
    require(const == struct.pack("<d", FEE), "0x459380 holds f64 10000.0")
    xor = [i for i in body if b["entry"] <= i.address < b["join"] and i.mnemonic == "xorpd"]
    require(len(xor) == 1 and xor[0].op_str == "xmm0, xmm0", name + ": one xorpd xmm0,xmm0 in the no-fee tail")
    between = [i for i in body if b["entry"] <= i.address < b["join"]]
    require(all(not i.mnemonic.startswith("j") and (i is xor[0] or not writes(i, {"xmm0"})) for i in between),
            name + ": the no-fee tail falls through to the join with xmm0 = 0")
    run = [i for i in body if b["join"] <= i.address < b["fee_store"]]
    store = by[b["fee_store"]]
    require(all(not i.mnemonic.startswith("j") and not i.mnemonic.startswith("call") and not writes(i, {"xmm0"})
                for i in run), name + ": straight line from the join to the fee store, xmm0 untouched")
    require(store.mnemonic == "movsd" and store.op_str == "qword ptr [rsp + %#x], xmm0" % (b["delta_at"] + 0x10),
            name + ": xmm0 stored at delta +0x10 (fee)")
    succ, indirect = successors(body)
    rz, rnz = reach(succ, [zero], {test.address}), reach(succ, [nonzero], {test.address})
    xor_at = xor[0].address
    require(b["fee_load"] in rz and xor_at not in rz and xor_at in rnz and b["fee_load"] not in rnz,
            name + ": flag 0 reaches only the 10000.0 load, a non-zero flag only the xorpd")
    require(b["sink_call"] in rz and b["sink_call"] in rnz, name + ": both sides reach the sink call")
    require(not [a for a in indirect if a in rz | rnz], name + ": no indirect jump on either side")
    charges = []
    for n, ins in enumerate(body):
        if ins.bytes[:2] == b"\xff\x15":
            slot = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
            if slot in (SLOT_CHARGE_A, SLOT_CHARGE_B):
                rdx = [p for p in body[max(0, n - 4):n] if p.mnemonic == "movabs" and p.op_str == "rdx, %#x" % CHARGE]
                charges.append([h(ins.address), h(slot), bool(rdx), ins.address in rz, ins.address in rnz])
    require(charges and all(c[2] and c[3] and not c[4] for c in charges)
            and sorted({c[1] for c in charges}) == [h(SLOT_CHARGE_A), h(SLOT_CHARGE_B)],
            name + ": slots 0x64e7170 and 0x64e7918 get rdx = 0x2540be400 only on the flag-0 side")
    flag_set, flag_arg = by[b["flag_set"]], by[b["flag_arg"]]
    pred = {}
    for at, targets in succ.items():
        for t in targets:
            pred.setdefault(t, []).append(at)
    # Instructions on some path from just after the flag load/store to the test (not through the test).
    on_path = reach(succ, [nxt[flag_set.address]], {test.address}) & reach(pred, [test.address], set())
    require(flag_arg.address in on_path and b["new_call"] in on_path, name + ": Vault::new lies between flag and test")
    rsp_moves = [(h(i.address), i.mnemonic, i.op_str) for i in body if i.address in on_path
                 and i.mnemonic != "call" and writes(i, {"rsp"})]
    after = nxt[b["new_call"]]
    require([m[1:] for m in rsp_moves] == [("push", "rbx"), ("push", "rax"), ("add", "rsp, 0x10")]
            and [int(m[0], 16) for m in rsp_moves] == [b["new_call"] - 2, b["new_call"] - 1, after],
            name + ": rsp moves on the path only by Vault::new's two argument pushes and their add rsp,0x10")
    if name == "arm":
        require((flag_set.mnemonic, flag_set.op_str) == ("mov", "byte ptr [rsp + 0x18], dl")
                and (flag_arg.mnemonic, flag_arg.op_str) == ("movzx", "r8d, byte ptr [rsp + 0x18]"),
                "arm: the flag byte [rsp+0x18] is stored at 0x2c3d722 and passed as Vault::new's r8")
        import capstone.x86 as x86
        local = frame_writes(body, succ)
        stores = [h(i.address) for i in body if i.address in on_path and frame_store(i, local, 0x18, 0x19)]
        require(not stores, "arm: no store between 0x2c3d722 and the test covers [rsp+0x18]")
        provenance = {"store": h(flag_set.address), "vault_new_r8": h(flag_arg.address), "stores_on_path": stores}
    else:
        require((flag_set.mnemonic, flag_set.op_str) == ("movzx", "r12d, byte ptr [rsp + 0xb0]")
                and (flag_arg.mnemonic, flag_arg.op_str) == ("movzx", "r8d, r12b"),
                name + ": r12b = byte [rsp+0xb0], passed as Vault::new's r8")
        clobber = [h(i.address) for i in body if i.address in on_path and writes(i, {"r12", "r12d", "r12w", "r12b"})]
        require(not clobber, name + ": no path from the flag load through Vault::new to the test writes r12")
        provenance = {"load": h(flag_set.address), "vault_new_r8": h(flag_arg.address), "r12_writes_on_path": clobber}
    provenance["on_path_instructions"] = len(on_path)
    provenance["rsp_moves_on_path"] = [list(m) for m in rsp_moves]
    preds = sorted(h(at) for at, t in succ.items() if xor_at in t)
    return {"test": [h(test.address), h(jcc.address)], "test_insn": [test.mnemonic, test.op_str, test.bytes.hex()],
            "jcc_insn": [jcc.mnemonic, jcc.op_str], "zero_side": h(zero), "nonzero_side": h(nonzero),
            "fee_load": [h(load.address), h(FEE_CONST), const.hex(), h(b["join"])], "xorpd": h(xor_at),
            "xorpd_predecessors": preds, "fee_store": h(store.address), "charges_zero_side": charges,
            "flag": provenance, "reached": {"zero_side": len(rz), "nonzero_side": len(rnz)}}


def flag_test_runs(image, name, patches=None):
    """The real flag test and its jcc, run for every byte value (review correction 2).

    The inner bodies hold the flag in r12, zero-extended by `movzx r12d, byte [rsp+0xb0]`; the run sets r12 to
    the value. The arm compares the frame byte [rsp+0x18]; the run writes the value into a patterned frame, so
    the neighbouring bytes are not zero. Each run stops at the first of the jcc's two successors.
    """
    b = BODIES[name]
    s, e, body = insns(image, b["start"], patches)
    by = {i.address: i for i in body}
    nxt = {i.address: body[n + 1].address for n, i in enumerate(body[:-1])}
    jcc = by[nxt[b["test"]]]
    zero, nonzero = int(jcc.op_str, 16), nxt[jcc.address]
    ends = []
    for value in range(0x100):
        rig = Rig(image, patches)
        rig.put(FRAME, pattern("flag-frame:" + name, 0x40))
        regs = {RSP: FRAME}
        if name == "arm":
            rig.m.memory.write(FRAME + 0x18, 1, value)
        else:
            regs[R12] = value
        ends.append(rig.drive(b["test"], regs, {zero, nonzero}, limit=2))
    require(all(end in (zero, nonzero) for end in ends), name + ": every flag run ends at a successor of the jcc")
    return {"from": h(b["test"]), "flag": "byte [rsp+0x18]" if name == "arm" else "r12 (zero-extended byte)",
            "zero_side": h(zero), "nonzero_side": h(nonzero), "values_run": len(ends),
            "zero_side_values": [v for v, end in enumerate(ends) if end == zero],
            "nonzero_side_count": sum(1 for end in ends if end == nonzero)}


def path_between(body, succ, start, end):
    """Instructions on some intra-FDE path from `start` to `end`, `end` excluded."""
    pred = {}
    for at, targets in succ.items():
        for t in targets:
            pred.setdefault(t, []).append(at)
    seen = reach(succ, [start], {end}) & reach(pred, [end], set())
    require(end in succ and start in seen | {end}, "%#x reaches %#x" % (start, end))
    return [i for i in body if i.address in seen]


def mode_word(image):
    """Review correction 2, the byte's domain: Vault::new widens its r8b into the +0 word of the context it passes
    to the move core, which compares that word with 1 and with 2."""
    s, e, body = insns(image, VAULT_NEW, detail=True)
    by, (succ, _) = {i.address: i for i in body}, successors(body)
    widen, store, arg, call = by[0x44AE4ED], by[0x44AE577], by[0x44AE596], by[0x44AE5AD]
    require([(i.mnemonic, i.op_str) for i in (widen, store, arg)] == [
        ("movzx", "edx, r8b"), ("mov", "qword ptr [rsp + 0xc8], rdx"), ("lea", "rsi, [rsp + 0xc8]")],
        "Vault::new: movzx edx,r8b; mov [rsp+0xc8],rdx; lea rsi,[rsp+0xc8]")
    rdx = {"rdx", "edx", "dx", "dl", "dh"}
    require(not [i for i in path_between(body, succ, widen.address + widen.size, store.address) if writes(i, rdx)],
            "Vault::new: rdx is not written between the widening and the store")
    rest = path_between(body, succ, store.address + store.size, call.address)
    require(arg in rest and not [i for i in rest if writes(i, {"rsp"})]
            and not [i for i in rest if i.address > arg.address and writes(i, {"rsi", "esi", "si", "sil"})],
            "Vault::new: rsi = rsp+0xc8 at the move-core call, rsp fixed after the store")
    import capstone.x86 as x86
    local = frame_writes(body, succ)
    covering = [h(i.address) for i in rest if frame_store(i, local, 0xC8, 0xD0)]
    require(not covering, "Vault::new: no store over [rsp+0xc8..0xd0] before the move-core call")
    s2, e2, core = insns(image, MOVE_CORE, detail=True)
    by2, (succ2, _) = {i.address: i for i in core}, successors(core)
    load, cmp1, cmp2 = by2[0x44AE82A], by2[0x44AE82D], by2[0x44AE911]
    require([(i.mnemonic, i.op_str) for i in (load, cmp1, cmp2)] == [
        ("mov", "r15, qword ptr [rsi]"), ("cmp", "r15, 1"), ("cmp", "r15d, 2")],
        "move core: r15 = [rsi], cmp r15,1, cmp r15d,2")
    require(not [i for i in core if i.address < load.address and writes(i, {"rsi", "esi", "si", "sil"})],
            "move core: rsi is the incoming context at the load")
    require(not [i for i in path_between(core, succ2, cmp1.address, cmp2.address) if writes(i, {"r15", "r15d"})],
            "move core: r15 is not written between the two compares")
    return {"widen": [h(widen.address), widen.mnemonic, widen.op_str], "store": [h(store.address), store.op_str],
            "context_arg": [h(arg.address), arg.op_str], "move_core_call": h(call.address),
            "move_core_load": [h(load.address), load.op_str],
            "move_core_compares": [[h(i.address), i.mnemonic, i.op_str] for i in (cmp1, cmp2)]}


def check_flag_runs(name, row):
    require(row["values_run"] == 0x100 and row["zero_side_values"] == [0] and row["nonzero_side_count"] == 0xFF,
            name + ": only the byte value 0 reaches the flag-0 side; 1, 2, 0x80 and every other value do not")


# ---------------------------------------------------------------- review correction 3: the flag's domain
# Each body's only caller is a wrapper, and each wrapper's only caller is an outer function. The three outer
# functions are 1794-byte clones: each stores the constant 0 at [rsp+7] (`store`), puts that byte's address at
# closure +0x88 (`lea`, `slot`; closure = rsp+0x80, `args`, passed in r8) and calls the wrapper (`call`). The wrapper
# keeps r8 (`keep`) and reloads it as the body's rsi before each body call (`calls`: reload, call). The body reads
# the byte through rsi+0x88 at entry (`entry`: mov reg,rsi; mov rdi,[reg+0x88]; movzx ...,byte [rdi]) and spills it
# to the frame byte its flag test reads (`spill`).
CHAINS = {
    "inner_a": dict(wrapper=0x5591200, calls=((0x5591392, 0x559139A), (0x55913F4, 0x55913FC)), keep=0x5591211,
                    outer=0x54A45A0, call=0x54A4B9C, store=0x54A493D, lea=0x54A4B5B, slot=0x54A4B60, args=0x54A4B8C,
                    entry=(0x559AC24, 0x559AC55, 0x559AC8F), spill=0x559AD2D),
    "inner_b": dict(wrapper=0x558F9E0, calls=((0x558FB72, 0x558FB7A), (0x558FBD4, 0x558FBDC)), keep=0x558F9F1,
                    outer=0x54A4CB0, call=0x54A52AC, store=0x54A504D, lea=0x54A526B, slot=0x54A5270, args=0x54A529C,
                    entry=(0x559E914, 0x559E945, 0x559E97F), spill=0x559EA1D),
    "arm": dict(wrapper=0x2C3C800, calls=((0x2C3C8F4, 0x2C3C8FA), (0x2C3C955, 0x2C3C95B)), keep=0x2C3C811,
                outer=0x2BDD3B0, call=0x2BDD9AC, store=0x2BDD74D, lea=0x2BDD96B, slot=0x2BDD970, args=0x2BDD99C,
                entry=(0x2C3D6B4, 0x2C3D6E5, 0x2C3D71F), spill=0x2C3D722),
}
# Recorded only: who calls the outer functions does not change the constant they store.
OUTER_CALLERS = {0x54A45A0: [["0x532e9fa", "call"]], 0x54A4CB0: [["0x532e84a", "call"]],
                 0x2BDD3B0: [["0x283b3ba", "call"]]}
FLAG_AT, ARGS_AT, FLAG_FIELD, ARGS_SLOT = 0x7, 0x80, 0x88, 0x20
REGS = {name: {name, *alias} for name, alias in (
    ("rsi", ("esi", "si", "sil")), ("rdi", ("edi", "di", "dil")), ("rbp", ("ebp", "bp", "bpl")),
    ("r8", ("r8d", "r8w", "r8b")), ("r13", ("r13d", "r13w", "r13b")), ("r14", ("r14d", "r14w", "r14b")),
    ("r15", ("r15d", "r15w", "r15b")), ("rdx", ("edx", "dx", "dl", "dh")), ("rax", ("eax", "ax", "al", "ah")),
    ("rbx", ("ebx", "bx", "bl", "bh")), ("rcx", ("ecx", "cx", "cl", "ch")), ("r9", ("r9d", "r9w", "r9b")),
    ("r10", ("r10d", "r10w", "r10b")), ("r11", ("r11d", "r11w", "r11b")), ("r12", ("r12d", "r12w", "r12b")))}
RIP_MODRM = re.compile(rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")   # mod 00, r/m 101: [rip+disp32]


def census_targets():
    out = {VAULT_NEW, SLOT_NEW}
    for name, c in CHAINS.items():
        out |= {BODIES[name]["start"], c["wrapper"], c["outer"]}
    return out


def text_references(image):
    """One pass over .text, cached: rel32 call/jmp (e8/e9), rel32 jcc (0f 80..8f) and [rip+disp32] operands with
    0, 1, 2 or 4 immediate bytes after the displacement that resolve to a census target. A byte scan can alias
    operand bytes as opcodes; every expectation below fixes the complete list, so an alias would surface as a
    failure."""
    cached = getattr(image, "flag_census_cache", None)
    if cached is not None:
        return cached
    targets = census_targets()
    base, text = image.text_bytes()
    out = {}
    for match in re.finditer(rb"[\xe8\xe9]", text):
        at = match.start()
        if at + 5 <= len(text):
            target = base + at + 5 + struct.unpack_from("<i", text, at + 1)[0]
            if target in targets:
                out.setdefault(target, []).append(["rel32", h(base + at), "call" if text[at] == 0xE8 else "jmp"])
    for match in re.finditer(rb"\x0f[\x80-\x8f]", text):
        at = match.start()
        if at + 6 <= len(text):
            target = base + at + 6 + struct.unpack_from("<i", text, at + 2)[0]
            if target in targets:
                out.setdefault(target, []).append(["jcc", h(base + at)])
    for match in RIP_MODRM.finditer(text):
        at = match.start()
        for imm in (0, 1, 2, 4):
            if at + 5 + imm <= len(text):
                target = base + at + 5 + imm + struct.unpack_from("<i", text, at + 1)[0]
                if target in targets:
                    out.setdefault(target, []).append(["rip", h(base + at), imm, text[max(at - 2, 0):at + 1].hex()])
    image.flag_census_cache = out
    return out


def references(image, target, extra_rela=()):
    """Every reference to `target`: the .text forms above, .rela.dyn addends of any relocation type, and `target` as
    an 8-byte value anywhere in the file outside .rela.dyn (whose own addend fields hold it for RELATIVE slots)."""
    require(target in census_targets(), "%#x is a census target" % target)
    rows = {"rel32": [], "jcc": [], "rip": [], "rela": [], "abs64": []}
    for row in text_references(image).get(target, []):
        rows[row[0]].append(row[1:] if row[0] != "jcc" else row[1])
    for slot, kind, addend, _sym in list(image.relocations()) + list(extra_rela):
        if addend == target:
            rows["rela"].append([h(slot), kind])
    rela = image.named[".rela.dyn"]
    word = struct.pack("<Q", target)
    at = image.blob.find(word)
    while at != -1:
        if not rela["offset"] <= at < rela["offset"] + rela["size"]:
            rows["abs64"].append(h(at))
        at = image.blob.find(word, at + 1)
    return rows


def flag_census(image, extra_rela=()):
    """Each body is called only by its wrapper (two direct calls) and each wrapper only by its outer function (one
    direct call); nothing else names them. Vault::new is reached only through slot 0x64e7b90, and that slot only by
    the three bodies' ff15 calls."""
    out = {}
    for name, c in CHAINS.items():
        body, wrapper, outer = BODIES[name]["start"], c["wrapper"], c["outer"]
        rb, rw, ro = (references(image, t, extra_rela) for t in (body, wrapper, outer))
        none = {"jcc": [], "rip": [], "rela": [], "abs64": []}
        require(rb == dict(rel32=[[h(at), "call"] for _, at in c["calls"]], **none)
                and all(image.fde(at) == image.exact_fde(wrapper) for _, at in c["calls"]),
                name + ": the body's only references are the two calls in its wrapper %#x" % wrapper)
        require(rw == dict(rel32=[[h(c["call"]), "call"]], **none) and image.fde(c["call"]) == image.exact_fde(outer),
                name + ": the wrapper's only reference is the call in %#x" % outer)
        require(ro == dict(rel32=OUTER_CALLERS[outer], **none), name + ": callers of the outer function %#x" % outer)
        out[name] = {"body": h(body), "callers": rb["rel32"], "wrapper": h(wrapper), "wrapper_callers": rw["rel32"],
                     "outer": h(outer), "outer_callers": ro["rel32"]}
    rn, rs = references(image, VAULT_NEW, extra_rela), references(image, SLOT_NEW, extra_rela)
    require(rn == {"rel32": [], "jcc": [], "rip": [], "rela": [[h(SLOT_NEW), 8]], "abs64": []},
            "Vault::new 0x44ae320 is named only by the RELATIVE slot 0x64e7b90")
    sites = sorted(int(at, 16) - 1 for at, imm, raw in rs["rip"] if imm == 0 and raw.endswith("ff15"))
    require(sites == sorted(b["new_call"] for b in BODIES.values()) and len(rs["rip"]) == 3
            and not rs["rel32"] and not rs["jcc"] and not rs["rela"] and not rs["abs64"],
            "slot 0x64e7b90 is named only by the three bodies' call [rip] instructions")
    out["vault_new"] = {"references": rn["rela"], "slot_calls": [h(at) for at in sites]}
    return out


def flow_graph(body):
    succ, _ = successors(body)
    pred = {}
    for at, targets in succ.items():
        for t in targets:
            pred.setdefault(t, []).append(at)
    return succ, pred


def dominates(succ, start, d, u):
    """Every intra-FDE path from the FDE start to `u` passes through `d` (calls assumed to return)."""
    return u in succ and u not in reach(succ, [start], {d})


def between(succ, pred, d, u):
    """Instructions on some path from `d` to `u` that meets neither again (both excluded)."""
    return reach(succ, succ[d], {d, u}) & reach(pred, pred.get(u, []), {d, u})


def leading_to(succ, pred, start, u):
    """Instructions on some path from the FDE start to `u` (`u` excluded)."""
    return reach(succ, [start], {u}) & reach(pred, pred.get(u, []), {u})


# Mnemonics whose first (memory) operand is only read. Every other instruction with a memory first operand counts as
# writing it (review finding 1: Capstone 5.0.7 leaves CS_AC_WRITE unset on the destination of movups and movupd, and
# also of movq, movlps/movhps, movnt*, pextr*, fstp and lock cmpxchg stores).
READ_ONLY_FIRST = {"cmp", "test", "bt", "push", "call", "nop", "ucomisd", "ucomiss", "comisd", "comiss", "prefetcht0",
                   "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw", "clflush", "mul", "imul", "div", "idiv",
                   "fld", "fild", "ldmxcsr", "fldcw"}


def mem_writes(ins):
    """Memory operands `ins` may write, as (base, index, displacement, size): Capstone's write flag, or the first
    operand when it is memory and the mnemonic does not only read it. A rep string store has size None (rcx
    elements, every byte from the start up)."""
    import capstone
    import capstone.x86 as x86
    out = []
    for k, op in enumerate(ins.operands):
        if op.type != x86.X86_OP_MEM or ins.mnemonic == "lea":
            continue
        if op.access & capstone.CS_AC_WRITE or (k == 0 and ins.mnemonic not in READ_ONLY_FIRST
                                                 and not ins.mnemonic.startswith("j")):
            out.append((ins.reg_name(op.mem.base) if op.mem.base else None,
                        ins.reg_name(op.mem.index) if op.mem.index else None, op.mem.disp,
                        None if ins.mnemonic.startswith("rep") else op.size))
    return out


def overlaps(d, size, lo, hi):
    """[d, d+size) meets [lo, hi); size None reaches every byte from d up."""
    return d < hi and (size is None or lo < d + size)


def rsp_store(ins, lo, hi):
    """`ins` writes memory [rsp+d, rsp+d+size) overlapping [rsp+lo, rsp+hi)."""
    return any(base == "rsp" and index is None and overlaps(d, size, lo, hi) for base, index, d, size in mem_writes(ins))


def rsp_load(ins, lo, hi):
    """`ins` reads memory [rsp+d, rsp+d+size) overlapping [rsp+lo, rsp+hi)."""
    import capstone
    import capstone.x86 as x86
    return any(op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_READ and op.mem.base
               and ins.reg_name(op.mem.base) == "rsp" and not op.mem.index and op.mem.disp < hi and lo < op.mem.disp + op.size
               for op in ins.operands)


def reads_reg(ins, family):
    read, _ = ins.regs_access()
    return any(ins.reg_name(r) in family for r in read)


def frame(body):
    """The prologue (pushes, then `sub rsp,N`), N, and every other rsp write that is not a call, ret, or an epilogue
    (`add rsp,N`, pops, ret)."""
    n = 0
    while body[n].mnemonic == "push":
        n += 1
    sub = body[n]
    require(sub.mnemonic == "sub" and sub.op_str.startswith("rsp, 0x"), "%#x: prologue pushes then sub rsp" % body[0].address)
    alloc = int(sub.op_str.split(", ")[1], 16)
    epilogue = set()
    for k, ins in enumerate(body):
        if ins.mnemonic == "ret":
            j = k - 1
            while body[j].mnemonic == "pop":
                epilogue.add(body[j].address)
                j -= 1
            require(body[j].mnemonic == "add" and body[j].op_str == "rsp, %#x" % alloc, "%#x: epilogue" % ins.address)
            epilogue.add(body[j].address)
    other = [(i.address, i.mnemonic, i.op_str) for i in body[n + 1:] if i.mnemonic not in ("call", "ret")
             and i.address not in epilogue and writes(i, {"rsp"})]
    return alloc, other


def outer_constant(image, name, patches=None):
    """The outer function stores the constant 0 at [rsp+7], the only write to that byte, before every path to the
    wrapper call; closure +0x88 ([rsp+0x108], the only write to it) holds its address; r8 = the closure."""
    c = CHAINS[name]
    s, e, body = insns(image, c["outer"], patches, detail=True)
    by = {i.address: i for i in body}
    succ, pred = flow_graph(body)
    alloc, other = frame(body)
    require(not other, name + ": the outer function moves rsp only in its prologue and epilogue")
    store, lea, slot, args, call = (by[c[k]] for k in ("store", "lea", "slot", "args", "call"))
    require((store.mnemonic, store.op_str, store.bytes.hex()) == ("mov", "byte ptr [rsp + 7], 0", "c644240700"),
            name + ": %#x stores the constant 0 at [rsp+7]" % store.address)
    require((lea.mnemonic, lea.op_str) == ("lea", "rax, [rsp + %d]" % FLAG_AT) and slot.address == lea.address + lea.size
            and (slot.mnemonic, slot.op_str) == ("mov", "qword ptr [rsp + %#x], rax" % (ARGS_AT + FLAG_FIELD)),
            name + ": lea rax,[rsp+7] then mov [rsp+0x108],rax")
    require((args.mnemonic, args.op_str) == ("lea", "r8, [rsp + %#x]" % ARGS_AT)
            and call.mnemonic == "call" and int(call.op_str, 16) == c["wrapper"],
            name + ": r8 = rsp+0x80 (the closure, so [rsp+0x108] is closure +0x88) at the wrapper call")
    local = frame_writes(body, succ)
    flag_writes = [h(i.address) for i in body if frame_store(i, local, FLAG_AT, FLAG_AT + 1)]
    slot_writes = [h(i.address) for i in body if frame_store(i, local, ARGS_AT + FLAG_FIELD, ARGS_AT + FLAG_FIELD + 8)]
    require(flag_writes == [h(store.address)] and slot_writes == [h(slot.address)],
            name + ": the only writes to [rsp+7] and to [rsp+0x108] in the FDE are the store and the pointer")
    low = escape_rows(r for r in frame_escapes(body, succ) if r[2] is None or r[2] <= FLAG_AT)
    require(low == [[h(slot.address), "store", h(FLAG_AT)], [h(call.address), "qword %s" % h(ARGS_AT + FLAG_FIELD), h(FLAG_AT)]],
            name + ": a frame address at or below [rsp+7] reaches memory only as closure +0x88 and a callee only "
            "through it, at the wrapper call (%r)" % low)
    dom = [h(i.address) for i in (store, slot, args) if dominates(succ, s, i.address, call.address)]
    require(len(dom) == 3, name + ": the store, the pointer and the closure lea lie on every path to the call")
    mid = [by[at] for at in between(succ, pred, args.address, call.address)]
    require(not [i for i in mid if i.mnemonic == "call" or writes(i, REGS["r8"])],
            name + ": r8 is not written between the closure lea and the call")
    return {"fde": [h(s), h(e)], "frame": h(alloc), "store": [h(store.address), store.op_str, store.bytes.hex()],
            "pointer": [h(lea.address), h(slot.address), "closure +%#x" % FLAG_FIELD],
            "closure": [h(args.address), args.op_str], "call": [h(call.address), h(c["wrapper"])],
            "writes_to_flag_byte": flag_writes, "writes_to_closure_slot": slot_writes,
            "escapes_at_or_below_flag": low, "dominate_call": dom}


def wrapper_pass(image, name, patches=None):
    """The wrapper keeps its r8 (the closure) in [rsp+0x20] (inner bodies) or r14 (arm) and passes it unchanged as
    the body's rsi at both body calls; its own stack stores stay inside its frame."""
    c = CHAINS[name]
    s, e, body = insns(image, c["wrapper"], patches, detail=True)
    by = {i.address: i for i in body}
    succ, pred = flow_graph(body)
    alloc, other = frame(body)
    require(not other, name + ": the wrapper moves rsp only in its prologue and epilogue")
    local = frame_writes(body, succ)
    ends = [(index, d, size) for i in body for base, index, d, size in mem_writes(i) if base == "rsp"]
    ends += [(None, off, size) for w in local.values() for off, size in w]
    require(all(index is None and off is not None and size is not None for index, off, size in ends),
            name + ": every frame store of the wrapper has a known offset and size")
    top = max(off + size for _, off, size in ends)
    require(top <= alloc, name + ": every frame store of the wrapper lies inside its own %#x-byte frame" % alloc)
    keep = by[c["keep"]]
    head = [i for i in body if i.address < keep.address]
    require(all(not i.mnemonic.startswith("j") and i.mnemonic not in ("call", "ret") and not writes(i, REGS["r8"])
                for i in head), name + ": r8 is still the incoming argument at %#x" % keep.address)
    if name == "arm":
        require((keep.mnemonic, keep.op_str) == ("mov", "r14, r8"), name + ": mov r14,r8")
        want, family = ("mov", "rsi, r14"), REGS["r14"]
        writes_keep = lambda i: writes(i, family)                                  # noqa: E731
        reads_keep = lambda i: reads_reg(i, family)                                # noqa: E731
    else:
        require((keep.mnemonic, keep.op_str) == ("mov", "qword ptr [rsp + %#x], r8" % ARGS_SLOT),
                name + ": mov [rsp+0x20],r8")
        want = ("mov", "rsi, qword ptr [rsp + %#x]" % ARGS_SLOT)
        writes_keep = lambda i: frame_store(i, local, ARGS_SLOT, ARGS_SLOT + 8)    # noqa: E731
        reads_keep = lambda i: rsp_load(i, ARGS_SLOT, ARGS_SLOT + 8)               # noqa: E731
        low = escape_rows(r for r in frame_escapes(body, succ) if r[2] is None or r[2] <= ARGS_SLOT)
        require(not low, name + ": no frame address at or below the closure slot [rsp+0x20] reaches a callee or "
                "memory (%r)" % low)
    rows = []
    for load_at, call_at in c["calls"]:
        load, call = by[load_at], by[call_at]
        require((load.mnemonic, load.op_str) == want and call.mnemonic == "call"
                and int(call.op_str, 16) == BODIES[name]["start"], name + ": %#x reloads the closure as rsi" % load_at)
        require(dominates(succ, s, keep.address, load.address), name + ": the keep lies on every path to %#x" % load_at)
        path = [by[at] for at in between(succ, pred, keep.address, load.address)]
        clobber = [h(i.address) for i in path if writes_keep(i)]
        uses = [h(i.address) for i in path if reads_keep(i)]
        require(not clobber, name + ": the closure is not overwritten before %#x (%r)" % (load_at, clobber))
        require(not uses, name + ": the closure is not read before %#x (%r)" % (load_at, uses))
        mid = [by[at] for at in between(succ, pred, load.address, call.address)]
        require(not [i for i in mid if i.mnemonic == "call" or writes(i, REGS["rsi"])],
                name + ": rsi is not written between %#x and the call" % load_at)
        rows.append([h(load.address), h(call.address), len(path)])
    return {"fde": [h(s), h(e)], "frame": h(alloc), "highest_rsp_store_end": h(top),
            "keep": [h(keep.address), keep.op_str], "calls": rows}


def body_flag(image, name, patches=None):
    """The body reads byte [[rsi+0x88]] at entry, before any call or branch, and that byte is what its flag test,
    Vault::new's r8 and the fee choice read: the spill lies on every path to the flag reload (inner bodies) or to the
    test (arm), and nothing on the way writes the register or the frame byte."""
    c, b = CHAINS[name], BODIES[name]
    s, e, body = insns(image, b["start"], patches, detail=True)
    by = {i.address: i for i in body}
    succ, pred = flow_graph(body)
    alloc, other = frame(body)
    e0, e1, e2 = (by[at] for at in c["entry"])
    reg, dst = ("r13", "edx") if name == "arm" else ("rbp", "r15d")
    require([(i.mnemonic, i.op_str) for i in (e0, e1, e2)] == [
        ("mov", reg + ", rsi"), ("mov", "rdi, qword ptr [%s + %#x]" % (reg, FLAG_FIELD)),
        ("movzx", dst + ", byte ptr [rdi]")], name + ": mov %s,rsi; mov rdi,[%s+0x88]; movzx %s,byte [rdi]" % (reg, reg, dst))
    head = [i for i in body if i.address <= e2.address]
    require(all(not i.mnemonic.startswith("j") and i.mnemonic not in ("call", "ret") for i in head),
            name + ": straight line from the entry to the flag read")
    require(not [i for i in head if i.address < e0.address and writes(i, REGS["rsi"])]
            and not [i for i in head if e0.address < i.address < e1.address and writes(i, REGS[reg])]
            and not [i for i in head if e1.address < i.address < e2.address and writes(i, REGS["rdi"])],
            name + ": rsi, then %s, then rdi carry the closure to the read" % reg)
    foreign = [[h(i.address), i.op_str] for i in head for base, index, d, size in mem_writes(i)
               if not (base == "rsp" and index is None and d + size <= alloc)]
    require(len(foreign) == 1 and foreign[0][1] == "qword ptr [rdx + 0x58], rcx"
            and not [i for i in head if i.address < int(foreign[0][0], 16) and writes(i, REGS["rdx"])],
            name + ": before the read only [rdx+0x58] (rdx = the incoming third argument) is written outside the frame")
    spill = by[c["spill"]]
    if name == "arm":
        # The frame byte itself is what Vault::new's r8 load and the test read; fee_branch shows no store covers
        # it and rsp moves only by Vault::new's argument pushes between the spill and the test.
        require(spill.address == e2.address + e2.size
                and (spill.mnemonic, spill.op_str) == ("mov", "byte ptr [rsp + 0x18], dl"),
                name + ": the byte goes straight to [rsp+0x18]")
        frame_uses, slot = [b["flag_arg"], b["test"]], 0x18
        dom = [h(at) for at in frame_uses if dominates(succ, s, spill.address, at)]
        reg_uses = []
    else:
        require((spill.mnemonic, spill.op_str) == ("mov", "byte ptr [rsp + 0xb0], r15b"),
                name + ": spill r15b to [rsp+0xb0]")
        path = [by[at] for at in between(succ, pred, e2.address, spill.address)]
        require(dominates(succ, s, e2.address, spill.address) and not [i for i in path if writes(i, REGS["r15"])],
                name + ": r15 (callee-saved) is not written between the read and the spill")
        reload = by[b["flag_set"]]
        path = [by[at] for at in between(succ, pred, spill.address, reload.address)]
        local = frame_writes(body, succ)
        require(not [i for i in path if frame_store(i, local, 0xB0, 0xB1)]
                and not [i for i in path if writes(i, {"rsp"}) and i.mnemonic != "call"],
                name + ": [rsp+0xb0] is not written and rsp does not move between the spill and the reload")
        frame_uses, slot = [reload.address], 0xB0
        dom = [h(at) for at in frame_uses if dominates(succ, s, spill.address, at)]
        # After the reload the flag lives in r12 (fee_branch: no r12 write up to the test).
        reg_uses = [b["flag_arg"], b["test"]]
        dom += [h(at) for at in reg_uses if dominates(succ, s, reload.address, at)]
    require(len(dom) == len(frame_uses) + len(reg_uses),
            name + ": the spill lies on every path to the frame byte's reads, the reload on every path to its uses")
    upto = set().union(*(leading_to(succ, pred, s, at) for at in frame_uses))
    low = escape_rows(r for r in frame_escapes(body, succ) if r[0] in upto and (r[2] is None or r[2] <= slot))
    require(not low, name + ": no frame address at or below [rsp+%#x] reaches a callee or memory on any path to its "
            "reads (%r)" % (slot, low))
    return {"fde": [h(s), h(e)], "frame": h(alloc), "entry": [[h(i.address), i.op_str] for i in (e0, e1, e2)],
            "writes_outside_frame_before_read": foreign, "spill": [h(spill.address), spill.op_str],
            "frame_byte_reads": [h(at) for at in frame_uses], "register_uses": [h(at) for at in reg_uses],
            "dominated": dom, "other_rsp_writes": [h(o[0]) for o in other]}


def flag_domain(image):
    out = {"census": flag_census(image), "chains": {}}
    for name in CHAINS:
        out["chains"][name] = {"outer": outer_constant(image, name), "wrapper": wrapper_pass(image, name),
                               "body": body_flag(image, name)}
    out["domain"] = {name: [0] for name in CHAINS}
    out["fee_tail"] = {name: [h(BODIES[name]["fee_load"]), FEE] for name in CHAINS}
    out["unreachable_tail"] = {name: h(BODIES[name]["entry"]) for name in CHAINS}
    return out


def calls_of(body, slots, direct):
    sites = []
    for ins in body:
        if ins.bytes[:2] == b"\xff\x15":
            slot = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
            if slot in slots:
                sites.append([h(ins.address), "slot", h(slot)])
        elif ins.mnemonic == "call" and ins.op_str in direct:
            sites.append([h(ins.address), "direct", ins.op_str])
    return sites


def statics(image):
    rel = image.relative()
    for slot, target in ((SLOT_NEW, VAULT_NEW), (SLOT_MOVE, MOVE_CORE), (SLOT_RECORD, RECORD_SINK),
                         (SLOT_DISCARD, DISCARD_SINK)):
        require(rel.get(slot) == target, "slot %#x -> %#x" % (slot, target))
    text = image.named[".text"]
    blob, base, off = image.blob, text["address"], text["offset"]
    new_sites, at = [], blob.find(b"\xff\x15", off, off + text["size"])
    while at != -1:
        va = base + at - off
        if va + 6 + struct.unpack_from("<i", blob, at + 2)[0] == SLOT_NEW:
            new_sites.append(h(va))
        at = blob.find(b"\xff\x15", at + 1, off + text["size"])
    require(new_sites == [h(b["new_call"]) for b in (BODIES["arm"], BODIES["inner_a"], BODIES["inner_b"])],
            "the three ff15 calls of slot 0x64e7b90")
    out = {"slots": {h(s): h(rel[s]) for s in (SLOT_NEW, SLOT_MOVE, SLOT_RECORD, SLOT_DISCARD)},
           "vault_new_callers": new_sites, "bodies": {}}
    for name, b in BODIES.items():
        s, e, body = insns(image, b["start"])
        sites = calls_of(body, {SLOT_NEW, SLOT_MOVE, SLOT_RECORD, SLOT_DISCARD}, {h(HASH)})
        require(sites == [[h(b["new_call"]), "slot", h(SLOT_NEW)], [h(b["ctx_call"]), "direct", h(HASH)],
                          [h(b["sink_call"]), "slot", h(b["slot"])]],
                name + ": Vault::new, then 0x421dc00, then one sink call")
        at = {i.address: n for n, i in enumerate(body)}[b["tag_add"]]
        require(body[at - 1].op_str == "rax, 0x8000000000000000" and body[at].op_str == "rax, 3"
                and body[at + 1].mnemonic == "mov", name + ": head 2^63 + 3 built at %#x" % b["tag_add"])
        out["bodies"][name] = {"fde": [h(s), h(e)], "calls": sites, "head_store": h(body[at + 1].address)}
    s, e, body = insns(image, VAULT_NEW)
    slots = sorted({h(ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0])
                    for ins in body if ins.bytes[:2] == b"\xff\x15"})
    require(slots == ["0x64df4a0", "0x64df4c0", "0x64df508", h(SLOT_MOVE)], "Vault::new calls no sink slot")
    by = {i.address: i for i in body}
    require(by[0x44AE5A7].op_str == "r9d, 1" and by[0x44AE5AD].bytes[:2] == b"\xff\x15", "r9d = 1 at the move core")
    direct = sorted({i.op_str for i in body if i.mnemonic == "call" and i.bytes[0] == 0xE8})
    out["vault_new"] = {"fde": [h(s), h(e)], "slots": slots, "direct_calls": direct}
    # 0x44e1250 decodes the same 25-variant niche as the serializer: index = word ^ 2^63 if negative, else 0x15.
    s, e, drop = insns(image, DROP_DELTA)
    seq = [(i.mnemonic, i.op_str) for i in drop[6:12]]
    require(seq == [("mov", "rsi, qword ptr [rdi]"), ("movabs", "rcx, 0x8000000000000000"), ("xor", "rcx, rsi"),
                    ("test", "rsi, rsi"), ("mov", "eax, 0x15"), ("cmovs", "rax, rcx")],
            "0x44e1250 dispatches on the LedgerDelta niche")
    out["drop_delta"] = {"fde": [h(s), h(e)], "niche_decode": [h(drop[6].address), h(drop[11].address)]}
    return out


def new_result_branch(image, name):
    """After Vault::new: `cmp dword [out],1` then `jne` to the Ok side. Only the Ok side reaches the sink call."""
    b = BODIES[name]
    s, e, body = insns(image, b["start"])
    at = {i.address: n for n, i in enumerate(body)}[b["new_call"]]
    add, cmp = body[at + 1], body[at + 2]
    jne = next(i for i in body[at + 3:at + 6] if i.mnemonic.startswith("j"))
    require((add.mnemonic, add.op_str) == ("add", "rsp, 0x10") and cmp.mnemonic == "cmp"
            and cmp.op_str.startswith("dword ptr [rsp + ") and cmp.op_str.endswith("], 1") and jne.mnemonic == "jne",
            name + ": Vault::new's result word is compared with 1 (Err) and jne goes to the Ok side")
    succ, _ = successors(body)
    ok, err = int(jne.op_str, 16), jne.address + jne.size
    r_ok, r_err = reach(succ, [ok], set()), reach(succ, [err], set())
    require(b["sink_call"] in r_ok and b["sink_call"] not in r_err and b["ctx_call"] not in r_err,
            name + ": only the Ok side of Vault::new reaches 0x421dc00 and the sink call")
    return {"cmp": [h(cmp.address), cmp.op_str], "ok_side": h(ok), "err_side": h(err), "err_reaches_sink": False}


# ---------------------------------------------------------------- interpreter plumbing
class Rig:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = Machine(image, patches)
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.bump = BUMP0

    def hook_slot(self, slot, fn):
        self.m.memory.statics[slot] = MARK_BASE + slot
        self.m.slots[MARK_BASE + slot] = fn

    def alloc(self, size):
        at = self.bump
        self.bump += (size + 0x3F) & ~0x3F
        return at

    def put(self, addr, data):
        self.m.memory.put_bytes(addr, data)

    def q(self, addr, value):
        self.m.memory.write(addr, 8, value)

    def read(self, addr, count):
        return self.m.memory.bytes_at(addr, count)

    def word(self, addr):
        return self.m.memory.read(addr, 8)

    def drive(self, pc, regs, stops, limit=40000):
        m = self.m
        m.regs = [POISON] * 16
        for reg, value in regs.items():
            m.regs[reg] = value
        m.xmm = [POISON | POISON << 64] * 16
        while pc not in stops:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = decode(m.read_code, pc)
                m.cache[pc] = row
            pc = m.step(row)
        return pc


def context_id(image, rsi, rdx, rcx, r8, patches=None):
    """The real 0x421dc00 with the call site's argument registers (only the memcpy import hooked)."""
    m = Machine(image, patches)
    m.memory.reset()
    m.memory.statics.clear()

    def memcpy(mm):
        r = mm.regs
        mm.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]
    m.memory.statics[SLOT_MEMCPY] = MARK_BASE + SLOT_MEMCPY
    m.slots[MARK_BASE + SLOT_MEMCPY] = memcpy
    out = HEAP_BASE + 0x100
    m.run(HASH, {RDI: out, RSI: rsi, RDX: rdx, RCX: rcx, R8: r8})
    return m.memory.bytes_at(out, 32)


def serialize(image, delta):
    """Run the real LedgerDelta serializer 0x53d2ff0 on a 0xb0-byte image with recording field writers."""
    rig = Rig(image)
    at, writer, state, buf = rig.alloc(0xB0), rig.alloc(0x18), rig.alloc(8), rig.alloc(0x1000)
    rig.put(at, delta)
    rig.put(writer, struct.pack("<QQQ", 0x1000, buf, 0))
    rig.q(state, writer)
    out = []

    def field(kind):
        def hook(m):
            r = m.regs
            if kind == "close":
                out.append(["close", rig.read(r[RSI], r[RDX]).decode()])
            elif kind == "tag":
                out.append(["tag", rig.read(r[RSI], r[RDX]).decode(), rig.read(r[RCX], r[R8]).decode()])
            else:
                out.append([kind, rig.read(r[RSI], r[RDX]).decode(), r[RCX] - at])
            r[RAX] = 0
        return hook
    for va, kind in FIELD_HELPERS.items():
        rig.m.calls[va] = field(kind)
    rig.m.run(SERIALIZER, {RDI: at, RSI: state})
    return out


# ---------------------------------------------------------------- the three create-vault tails
def body_run(image, name, amount, state_tag=1, patches=None, fee_path=False):
    b = BODIES[name]
    rig = Rig(image, patches)
    calls, sinks = [], []
    rig.put(FRAME, pattern("frame:" + name, 0x400))
    stale = rig.read(FRAME + b["delta_at"], 0xB0)
    rig.q(FRAME + b["state_at"], BASE)
    rig.put(FRAME + VAULT_AT, VAULT)
    rig.put(FRAME + b["key0_at"], CREATOR)
    rig.q(FRAME + b["amount_at"], amount)
    rig.put(BASE, pattern("state-head", 0x80))
    rig.q(BASE, state_tag)
    rig.put(BASE + 0x60, TIME)
    rig.m.memory.write(BASE + b["mode_at"], 1, 2)

    def alloc(m):
        calls.append(["alloc", m.regs[RDI]])
        m.regs[RAX] = rig.alloc(m.regs[RDI])

    def memcpy(m):
        r = m.regs
        calls.append(["memcpy", h(r[RDI] - FRAME), h(r[RSI] - FRAME), r[RDX]])
        m.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def ctx(m):
        r = m.regs
        calls.append(["hash", h(r[RDI] - FRAME), r[RSI] & 0xFF, h(r[RDX]), h(r[RCX]), r[R8]])
        rig.put(r[RDI], context_id(image, r[RSI], r[RDX], r[RCX], r[R8], patches))

    def sink(kind):
        def fn(m):
            r = m.regs
            cap, ptr, n = (rig.word(r[RSI] + 8 * i) for i in range(3))
            sinks.append({"sink": kind, "receiver": h(r[RDI] - BASE),
                          "users": {"cap": cap, "len": n, "keys": [rig.read(ptr + 20 * i, 20).hex() for i in range(n)]},
                          "time": rig.read(r[RDX], 12).hex(), "hash": rig.read(r[RCX], 32).hex(),
                          "delta": rig.read(r[R8], 0xB0).hex()})
        return fn
    rig.hook_slot(SLOT_ALLOC, alloc)
    rig.hook_slot(SLOT_MEMCPY, memcpy)
    rig.hook_slot(SLOT_RECORD, sink("record"))
    rig.hook_slot(SLOT_DISCARD, sink("discard"))
    rig.m.calls[HASH] = ctx
    regs = {RSP: FRAME}
    if fee_path and b["fee_regs"].get("rbp") == "state":
        regs[RBP] = BASE
    end = rig.drive(b["fee_load"] if fee_path else b["entry"], regs, {b["stop"]})
    return {"end": h(end), "calls": calls, "sinks": sinks, "stale_tail": stale[0x2C:].hex()}


def check_body(name, amount, row, serialized=None, fee=0.0):
    b = BODIES[name]
    head = pattern("state-head", 0x80)
    a, bw = struct.unpack_from("<Q", head, 0x28)[0], struct.unpack_from("<Q", head, 8)[0]
    require(row["end"] == h(b["stop"]) and len(row["sinks"]) == 1, name + ": one sink call")
    s = row["sinks"][0]
    require(s["sink"] == ("record" if b["slot"] == SLOT_RECORD else "discard") and s["receiver"] == h(b["receiver"]),
            name + ": sink and receiver")
    require(s["users"] == {"cap": 2, "len": 2, "keys": [CREATOR.hex(), VAULT.hex()]} and s["time"] == TIME.hex(),
            name + ": users [frame key, vault] and block time")
    hashes = [c for c in row["calls"] if c[0] == "hash"]
    require(len(hashes) == 1 and hashes[0][2:] == [2, h(a), h(bw), 0]
            and s["hash"] == context_id_cached(a, bw).hex(), name + ": hash = 0x421dc00(mode, [+0x28], [+8], 0)")
    d = bytes.fromhex(s["delta"])
    want = struct.pack("<Qdd", NICHE + 3, float(amount) / 1e6, fee) + VAULT
    require(d[:0x2C] == want, name + ": vaultCreate head, usdc = u64 amount / 1e6, fee = %r, vault at +0x18" % fee)
    require(d[0x2C:].hex() == row["stale_tail"], name + ": bytes past +0x2c are the frame's previous contents")
    copies = [c for c in row["calls"] if c[0] == "memcpy"]
    require(copies == ([] if b["copy_at"] is None else [["memcpy", h(b["copy_at"]), h(b["delta_at"]), 0xB0]]),
            name + ": the discarding bodies copy the 0xb0-byte delta before the sink; the recording one does not")
    if serialized is not None:
        fields = sorted(c for c in serialized if c[0] not in ("tag", "close"))
        require([c for c in serialized if c[0] == "tag"] == [["tag", "type", "vaultCreate"]]
                and fields == [["address", "vault", 0x18], ["f64", "fee", 0x10], ["f64", "usdc", 0x08]],
                name + ": the serializer names it vaultCreate {vault +0x18, usdc +0x08, fee +0x10}")


CONTEXT = {}


def context_id_cached(a, b):
    return CONTEXT[(a, b)]


# ---------------------------------------------------------------- Vault::new after the move core
def vault_new_tail(image, head, patches=None):
    rig = Rig(image, patches)
    calls = []
    rig.put(FRAME, pattern("vault-new-frame", 0x300))
    result = struct.pack("<Q", head) + pattern("move-result", 0xA8)
    rig.put(FRAME + 0x180, result)
    vault_obj = pattern("vault-object", 0xB8)
    rig.put(FRAME + 0xC8, vault_obj)
    out = rig.alloc(0xC0)
    rig.put(out, pattern("output", 0xC0))

    def drop_delta(m):
        calls.append(["drop_delta", h(m.regs[RDI] - FRAME), rig.read(m.regs[RDI], 0xB0) == result])

    def drop_vault(m):
        calls.append(["drop_vault", h(m.regs[RDI] - FRAME)])

    def memcpy(m):
        r = m.regs
        calls.append(["memcpy", h(r[RDI] - out), h(r[RSI] - FRAME), r[RDX]])
        m.memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]
    rig.m.calls[DROP_DELTA] = drop_delta
    rig.m.calls[DROP_VAULT] = drop_vault
    rig.hook_slot(SLOT_MEMCPY, memcpy)
    end = rig.drive(0x44AE5B3, {RSP: FRAME, RBX: out}, {0x44AE3A7})
    got = rig.read(out, 0xC0)
    return {"end": h(end), "calls": calls, "out_word0": struct.unpack_from("<Q", got)[0],
            "out_vault": got[8:0xC0] == vault_obj, "out_err_fields": got[0x10:0x80] == result[0x10:0x80],
            "out_rest_kept": got[8:0x10] + got[0x80:] == pattern("output", 0xC0)[8:0x10] + pattern("output", 0xC0)[0x80:]}


def check_vault_new(ok, err):
    require(ok["end"] == "0x44ae3a7" and ok["calls"] == [["drop_delta", "0x238", True], ["memcpy", "0x8", "0xc8", 0xB8]]
            and ok["out_word0"] == 0 and ok["out_vault"],
            "Vault::new Ok: the move core's 0xb0-byte vaultDeposit is copied and dropped; Ok(vault object)")
    require(err["end"] == "0x44ae3a7" and err["calls"] == [["drop_vault", "0xc8"]] and err["out_word0"] == 1
            and err["out_err_fields"] and err["out_rest_kept"],
            "Vault::new Err: result +0x10..+0x80 forwarded as Err, the new vault dropped")


# ---------------------------------------------------------------- controls
def controls(image):
    originals = {0x559BA02: 0x03, 0x559F6F2: 0x03, 0x2C3E458: 0x9B, 0x44AE5BD: 0x19, 0x559B910: 0x7C,
                 0x2C3E288: 0x91, 0x559B413: 0x08, 0x559B414: 0x01, 0x2C3DEB3: 0x80, 0x2C3DEB4: 0x7C,
                 0x2C3DEB7: 0x00, 0x559B412: 0x84}
    for va, byte in originals.items():
        require(image.blob[image.offset(va)] == byte, "control site %#x holds %#x" % (va, byte))

    def detected(fn):
        try:
            fn()
        except (SystemExit, Halt, KeyError, IndexError) as err:
            return str(err)[:140] or type(err).__name__
        return None
    out = []
    for label, name, patch in (("inner_a head 2^63+3 -> 2^63+4", "inner_a", {0x559BA02: 0x04}),
                               ("inner_b head 2^63+3 -> 2^63+4", "inner_b", {0x559F6F2: 0x04}),
                               ("arm receiver +0xb9b -> +0xb9c", "arm", {0x2C3E458: 0x9C})):
        def run(name=name, patch=patch):
            row = body_run(image, name, AMOUNTS[0], patches=patch)
            check_body(name, AMOUNTS[0], row, serialize(image, bytes.fromhex(row["sinks"][0]["delta"])))
        out.append([label, detected(run)])
    out.append(["Vault::new Err head 2^63+0x19 -> 2^63+4", detected(lambda: check_vault_new(
        vault_new_tail(image, NICHE + 4, {0x44AE5BD: 0x04}), vault_new_tail(image, EMPTY, {0x44AE5BD: 0x04})))])
    # The movsd/xorpd choice: the flag-0 tail's jmp redirected onto the xorpd must lose the 10000.0 fee.
    for label, name, patch in (("inner_a fee jmp lands on the xorpd (0x559b90f +0x7c -> +0x78)", "inner_a",
                                {0x559B910: 0x78}),
                               ("arm fee jmp lands on the xorpd (0x2c3e287 +0x91 -> +0x79)", "arm", {0x2C3E288: 0x79})):
        def run(name=name, patch=patch):
            row = body_run(image, name, AMOUNTS[0], patches=patch, fee_path=True)
            check_body(name, AMOUNTS[0], row, None, FEE)
        out.append([label, detected(run)])
    # The static side: inner A's je retargeted to its own fall-through sends flag 0 to the xorpd side.
    out.append(["inner_a flag je retargeted to the non-zero side (0x559b413 rel32 -> 0)",
                detected(lambda: fee_branch(image, "inner_a", {0x559B413: 0x00, 0x559B414: 0x00}))])
    # Review correction 2: the flag runs must see a test that reads only some bits of the byte.
    out.append(["arm cmp byte [rsp+0x18],0 -> test byte [rsp+0x18],1 (0x2c3deb3 80 7c -> f6 44, 0x2c3deb7 0 -> 1)",
                detected(lambda: check_flag_runs("arm", flag_test_runs(
                    image, "arm", {0x2C3DEB3: 0xF6, 0x2C3DEB4: 0x44, 0x2C3DEB7: 0x01})))])
    out.append(["inner_a je -> jns after test r12b,r12b (0x559b412 0x84 -> 0x89)",
                detected(lambda: check_flag_runs("inner_a", flag_test_runs(image, "inner_a", {0x559B412: 0x89})))])
    require(all(r[1] for r in out), "every control is detected: %r" % out)
    return out


def run_controls(image, originals, rows, kind):
    """Each control patches real bytes (or adds a relocation) and must fail the check it targets with the condition
    it names: `expect` must occur in the failure message (review finding 2). The original byte at each patched site
    is asserted first."""
    for va, byte in originals.items():
        require(image.blob[image.offset(va)] == byte, "%s control site %#x holds %#x" % (kind, va, byte))
    out = []
    for label, expect, fn in rows:
        try:
            fn()
            message = None
        except (SystemExit, KeyError, IndexError) as err:
            message = str(err) or type(err).__name__
        require(message is not None, "%s control not detected: %s" % (kind, label))
        require(expect in message, "%s control %r fails %r, not the condition it names (%r)" % (kind, label, message, expect))
        out.append([label, expect, message[:200]])
    return out


def flag_controls(image):
    """Review correction 3: each control changes one to three bytes of the real code, or adds one relocation."""
    originals = {0x54A4941: 0x00, 0x54A5051: 0x00, 0x2BDD751: 0x00, 0x54A4ABD: 0x20, 0x559121A: 0x30,
                 0x2C3C816: 0xCD, 0x559AEB2: 0x89, 0x559AEB5: 0x28, 0x559AEB6: 0x02, 0x559AD18: 0x4C, 0x559E948: 0x88,
                 0x54A4B78: 0x7F, 0x54A4B7B: 0x50, 0x54A47FB: 0x3E, 0x55913DE: 0x30}
    rows = []
    for label, expect, check, name, patch in (
            ("inner_a outer stores 1, not 0, at [rsp+7] (0x54a4941 0 -> 1)", "stores the constant 0 at [rsp+7]",
             outer_constant, "inner_a", {0x54A4941: 1}),
            ("inner_b outer stores 1, not 0, at [rsp+7] (0x54a5051 0 -> 1)", "stores the constant 0 at [rsp+7]",
             outer_constant, "inner_b", {0x54A5051: 1}),
            ("arm outer stores 1, not 0, at [rsp+7] (0x2bdd751 0 -> 1)", "stores the constant 0 at [rsp+7]",
             outer_constant, "arm", {0x2BDD751: 1}),
            ("inner_a outer: mov qword [rsp+0x20],0 -> [rsp+4], a second write over the flag byte (0x54a4abd)",
             "the only writes to [rsp+7] and to [rsp+0x108]", outer_constant, "inner_a", {0x54A4ABD: 0x04}),
            ("inner_a outer: je 0x54a493d (0x54a47f9) -> je 0x54a4942, a path to the call that skips mov byte [rsp+7],0 "
             "(review finding 2, T2)", "lie on every path to the call", outer_constant, "inner_a", {0x54A47FB: 0x43}),
            ("inner_a wrapper: mov [rsp+0x30],rcx -> [rsp+0x20], overwriting the kept closure (0x559121a)",
             "the closure is not overwritten before", wrapper_pass, "inner_a", {0x559121A: 0x20}),
            ("arm wrapper: mov r13,rcx -> mov r14,rcx, overwriting the kept closure (0x2c3c816)",
             "the closure is not overwritten before", wrapper_pass, "arm", {0x2C3C816: 0xCE}),
            ("inner_a wrapper: mov rax,[rsp+0x30] (0x55913da) -> [rsp+0x20], a read of the kept closure before its "
             "reload (review finding 2, T6)", "the closure is not read before", wrapper_pass, "inner_a", {0x55913DE: 0x20}),
            ("inner_a body: mov [rsp+0x228],r9 -> [rsp+0xb0] between the spill and the reload (0x559aeb5)",
             "[rsp+0xb0] is not written", body_flag, "inner_a", {0x559AEB5: 0xB0, 0x559AEB6: 0x00}),
            ("inner_a body: the same store as the one byte mov byte [rsp+0xb0],r9b (0x559aeb2 89 -> 88; review "
             "finding 2)", "[rsp+0xb0] is not written", body_flag, "inner_a", {0x559AEB2: 0x88, 0x559AEB5: 0xB0, 0x559AEB6: 0x00}),
            ("inner_a body: mov r9,[rsp+8] -> mov r15,[rsp+8] between the read and the spill (0x559ad18)",
             "r15 (callee-saved) is not written", body_flag, "inner_a", {0x559AD18: 0x7C}),
            ("inner_b body reads closure +0x80, not +0x88 (0x559e948)", "mov rbp,rsi; mov rdi,[rbp+0x88]",
             body_flag, "inner_b", {0x559E948: 0x80}),
            ("inner_a outer: movdqa [rsp+0x150],xmm0 (0x54a4b76) -> movupd [rsp+0x100], over closure +0x88 "
             "(review finding 1: Capstone marks the movupd destination READ only)",
             "the only writes to [rsp+7] and to [rsp+0x108]", outer_constant, "inner_a", {0x54A4B78: 0x11, 0x54A4B7B: 0x00})):
        rows.append((label, expect, lambda check=check, name=name, patch=patch: check(image, name, patch)))
    rows.append(("a RELATIVE relocation naming inner_a 0x559ac10 (address-taken body)", "the body's only references",
                 lambda: flag_census(image, [(0x64EF000, 8, BODIES["inner_a"]["start"], 0)])))
    return run_controls(image, originals, rows, "flag-domain")


# ---------------------------------------------------------------- frame-slot provenance (review follow-up)
# Each body copies the closure's pointees into its frame in straight-line code at entry: frame offset ->
# (closure field, offset in the pointee, size). Fields +0x68, +0x70, +0x78 point at A (the creator), B (the
# vault) and the amount word.
ENTRY_COPIES = {
    "inner_a": {0x50: (0x68, 0, 16), 0x60: (0x68, 16, 4), 0x70: (0x70, 0, 16), 0x80: (0x70, 16, 4), 0xB8: (0x78, 0, 8),
                0x210: (0x68, 0, 16), 0x220: (0x68, 16, 4), 0x90: (0x70, 0, 16), 0xA0: (0x70, 16, 4)},
    "arm": {0x70: (0x68, 0, 16), 0x80: (0x68, 16, 4), 0x40: (0x70, 0, 16), 0x50: (0x70, 16, 4), 0x88: (0x78, 0, 8),
            0x18: (0x88, 0, 1), 0x1E0: (0x68, 0, 16), 0x1F0: (0x68, 16, 4), 0x90: (0x70, 0, 16), 0xA0: (0x70, 16, 4)},
}
ENTRY_COPIES["inner_b"] = ENTRY_COPIES["inner_a"]
# The tail instructions (reachable from either fee tail, before `stop`) that read each event slot.
TAIL_READS = {
    "inner_a": {"amount": [0x559B98D], "vault": [0x559B9C3, 0x559B9D1, 0x559BA3D, 0x559BA4B], "key0": [0x559BA28, 0x559BA32]},
    "inner_b": {"amount": [0x559F67D], "vault": [0x559F6B3, 0x559F6C1, 0x559F72D, 0x559F73B], "key0": [0x559F718, 0x559F722]},
    "arm": {"amount": [0x2C3E31D], "vault": [0x2C3E353, 0x2C3E361, 0x2C3E3C8, 0x2C3E3D6], "key0": [0x2C3E3B3, 0x2C3E3BD]},
}
# The one frame address below the amount and vault slots that leaves rsp on their paths: the entry copy of A,
# handed to a direct call (lea, its register, the call, the callee).
A_ESCAPE = {"inner_a": (0x559B7FF, 0x50, "rdx", 0x559B804, 0x4EF4560),
            "inner_b": (0x559F4EF, 0x50, "rdx", 0x559F4F4, 0x4EF4560),
            "arm": (0x2C3E270, 0x70, "rsi", 0x2C3E27A, 0x2A8A8E0)}
# Vault::new's r9 at each call: the body keeps the closure in rbp (inner) or r13 (arm), spills it to a frame qword
# and reloads it after reusing the register.
DEPOSIT = {"inner_a": dict(reg="rbp", slot=0x10, keep=0x559AD28, reload=0x559B1AA, arg=0x559B1AF),
           "inner_b": dict(reg="rbp", slot=0x10, keep=0x559EA18, reload=0x559EE9A, arg=0x559EE9F),
           "arm": dict(reg="r13", slot=0x08, keep=0x2C3D7B3, reload=0x2C3DB1C, arg=0x2C3DC39)}
DEPOSIT_SITES = dict(load=0x44AE347, bound=0x44AE34B, high_cmp=0x44AE355, high_jae=0x44AE358, low_cmp=0x44AE35A,
                     low_ja=0x44AE360, cont=0x44AE3BC, move=0x44AE5A1, call=0x44AE5AD, overwrite=0x44AE4A0)
# Offsets inside each (identical-layout) outer: the two loads of action word +0x40 and where they go.
OUTER_WORD = dict(action=0x11, load=0x119, store=0x122, spill=0x3E9, reload=0x4BF, wide=0x522, wide_store=0x526,
                  lea=0x59B, ptr=0x5A3)


def on_paths(succ, pred, d, u):
    """Instructions on some intra-FDE path from `d` to `u` that does not meet `d` again (`d` excluded; `u` and
    cycles through it included)."""
    return reach(succ, succ[d], {d}) & reach(pred, [u] + pred.get(u, []), {d})


# Frame addresses held in registers and frame qwords (review finding 1). A forward dataflow over the intra-FDE CFG
# from the FDE start gives, before each instruction, the registers (and the frame qwords) that may hold a frame
# address, as the set of its offsets from rsp, or ANY. Calls return and clobber the SysV caller-saved registers.
# Assumed, not checked: a callee does not return an address into its caller's frame. `frame_flow_record` lists, per
# FDE, the writes that assumption decides (with `returns`, a call that may have received a frame address, in an
# argument register or a pushed stack argument, returns ANY in rax). A frame address stored outside a known frame
# qword, or moved to a non-general register, is a failure.
FAMILY = {"rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp"}
for _reg, _alias in REGS.items():
    for _a in _alias:
        FAMILY[_a] = _reg
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
ANY, WIDEN = "any", 16


def _fam(ins, reg):
    return FAMILY.get(ins.reg_name(reg)) if reg else None


def _join(a, b):
    if a == ANY or b == ANY:
        return ANY
    u = a | b
    return ANY if len(u) > WIDEN else u


def _merge(s1, s2):
    out = dict(s1)
    for k, val in s2.items():
        out[k] = _join(out[k], val) if k in out else val
    return out


def _targets(ins, st, base, index, d):
    """Frame offsets a memory operand addresses: a frozenset, ANY, or None (not the frame)."""
    b, i = FAMILY.get(base), FAMILY.get(index)
    if b == "rsp" and i is None:
        return frozenset([d])
    if b in st and i is None and st[b] != ANY:
        return frozenset(x + d for x in st[b])
    if b in st or i in st or b == "rsp" or i == "rsp":
        return ANY
    return None


def _stored_value(ins, st):
    """The frame offsets the register source of a store may hold (rsp itself is offset 0), or None."""
    import capstone.x86 as x86
    value = None
    for k, op in enumerate(ins.operands):
        if k > 0 and op.type == x86.X86_OP_REG:
            r = _fam(ins, op.reg)
            if r in st or r == "rsp":
                value = _join(value or frozenset(), frozenset([0]) if r == "rsp" else st[r])
    return value


def _transfer(ins, st, bad, returns):
    import capstone
    import capstone.x86 as x86
    st, ops, mn = dict(st), ins.operands, ins.mnemonic
    if mn == "call":
        passed = any(r in st for r in ARG_REGS) or "pushed" in st
        for r in CALLER_SAVED:
            st.pop(r, None)
        if passed and returns:
            st["rax"] = ANY
        return st
    if mn == "push":
        if ops[0].type == x86.X86_OP_REG and _fam(ins, ops[0].reg) in st:
            st["pushed"] = _join(st.get("pushed", frozenset()), st[_fam(ins, ops[0].reg)])
        elif (ops[0].type == x86.X86_OP_REG and _fam(ins, ops[0].reg) == "rsp") or (
                ops[0].type == x86.X86_OP_MEM and _targets(ins, st, ins.reg_name(ops[0].mem.base) if ops[0].mem.base
                                                           else None, ins.reg_name(ops[0].mem.index) if ops[0].mem.index
                                                           else None, ops[0].mem.disp) is not None):
            bad.append([h(ins.address), "push of rsp or of a frame word (not tracked)"])
        return st
    if mn in ("add", "sub") and ops[0].type == x86.X86_OP_REG and _fam(ins, ops[0].reg) == "rsp":
        st.pop("pushed", None)
        return st
    if mn in ("ret", "pop") or mn.startswith("j"):
        if mn == "pop" and ops[0].type == x86.X86_OP_REG:
            st.pop(_fam(ins, ops[0].reg), None)
        return st
    # Value read from memory: a frame qword that holds a frame address passes it on.
    loaded = None
    for op in ops:
        if op.type == x86.X86_OP_MEM and mn != "lea" and op.access & capstone.CS_AC_READ:
            t = _targets(ins, st, ins.reg_name(op.mem.base) if op.mem.base else None,
                         ins.reg_name(op.mem.index) if op.mem.index else None, op.mem.disp)
            slots = [k for k in st if isinstance(k, int)]
            if t == ANY and slots:
                loaded = ANY
            elif t:
                for x in t:
                    for k in slots:
                        if k == x and op.size == 8:
                            loaded = _join(loaded or frozenset(), st[k])
                        elif x < k + 8 and k < x + op.size:
                            loaded = ANY
    # Stores: a frame address kept in a frame qword is tracked; anywhere else it is a failure. A definite store
    # (one known offset) of anything else over a tracked qword ends its tracking.
    value = _stored_value(ins, st)
    for base, index, d, size in mem_writes(ins):
        t = _targets(ins, st, base, index, d)
        if value is not None:
            if t in (None, ANY) or size != 8:
                bad.append([h(ins.address), "frame address stored outside a known frame qword"])
                continue
            for x in t:
                st[x] = _join(st[x], value) if (x in st and len(t) > 1) else value
        elif t not in (None, ANY) and len(t) == 1 and size is not None:
            (x,) = t
            for k in [k for k in st if isinstance(k, int) and k < x + size and x < k + 8]:
                del st[k]
    regs_read, regs_written = ins.regs_access()
    written = {FAMILY.get(ins.reg_name(r)) for r in regs_written} - {None, "rsp"}
    other = [ins.reg_name(r) for r in regs_written if FAMILY.get(ins.reg_name(r)) is None
             and ins.reg_name(r) not in ("rflags", "rip")]
    reads = {FAMILY.get(ins.reg_name(op.reg)) for op in ops if op.type == x86.X86_OP_REG and op.access & capstone.CS_AC_READ}
    if other and (reads & (set(st) | {"rsp"}) or loaded):
        bad.append([h(ins.address), "frame address moved to " + ",".join(other)])
    if not written:
        return st
    if mn == "lea":
        d = _fam(ins, ops[0].reg)
        mem = ops[1].mem
        t = _targets(ins, st, ins.reg_name(mem.base) if mem.base else None,
                     ins.reg_name(mem.index) if mem.index else None, mem.disp)
        if t is not None and ins.reg_name(ops[0].reg) != d:
            t = ANY
        if t is None:
            st.pop(d, None)
        else:
            st[d] = t
        return st
    if mn == "mov" and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG:
        d, s = _fam(ins, ops[0].reg), _fam(ins, ops[1].reg)
        val = frozenset([0]) if s == "rsp" else st.get(s)
        if val is not None and (ins.reg_name(ops[0].reg) != d or ins.reg_name(ops[1].reg) != s):
            val = ANY
        if val is None:
            st.pop(d, None)
        else:
            st[d] = val
        return st
    if mn in ("add", "sub") and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_IMM:
        d = _fam(ins, ops[0].reg)
        if d in st and st[d] != ANY and ins.reg_name(ops[0].reg) == d:
            k = ops[1].imm if mn == "add" else -ops[1].imm
            st[d] = frozenset(x + k for x in st[d])
            return st
    if mn == "xchg" and all(op.type == x86.X86_OP_REG for op in ops):
        a, b = _fam(ins, ops[0].reg), _fam(ins, ops[1].reg)
        va, vb = st.pop(a, None), st.pop(b, None)
        if vb is not None:
            st[a] = vb if ins.reg_name(ops[0].reg) == a else ANY
        if va is not None:
            st[b] = va if ins.reg_name(ops[1].reg) == b else ANY
        return st
    if mn.startswith("cmov") and ops[0].type == x86.X86_OP_REG:
        d = _fam(ins, ops[0].reg)
        src_val = st.get(_fam(ins, ops[1].reg)) if ops[1].type == x86.X86_OP_REG else loaded
        if src_val is not None:
            st[d] = _join(st[d], src_val) if d in st else src_val
        return st
    if mn == "mov" and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_MEM:
        d = _fam(ins, ops[0].reg)
        if loaded is None:
            st.pop(d, None)
        else:
            st[d] = loaded if ins.reg_name(ops[0].reg) == d else ANY
        return st
    # Any other register write: a frame address at an unknown offset if a value it reads may be one.
    tainted = bool(reads & (set(st) | {"rsp"})) or loaded is not None
    zeroing = mn in ("xor", "sub", "pxor", "xorps", "xorpd") and len(ops) == 2 and ops[0].type == ops[1].type == x86.X86_OP_REG \
        and ops[0].reg == ops[1].reg
    for r in written:
        if tainted and not zeroing:
            st[r] = ANY
        else:
            st.pop(r, None)
    return st


def frame_flow(body, succ, returns=False):
    """In-state at every instruction reachable from the FDE start, and the failures (`bad`) met on the way."""
    by = {i.address: i for i in body}
    start = body[0].address
    state, todo, bad = {start: {}}, [start], []
    while todo:
        at = todo.pop()
        out = _transfer(by[at], state[at], bad, returns)
        for t in succ.get(at, []):
            if t not in by:
                continue
            new = out if t not in state else _merge(state[t], out)
            if t not in state or new != state[t]:
                state[t] = new
                todo.append(t)
    return state, sorted({tuple(b) for b in bad})


def frame_writes(body, succ, returns=False):
    """Frame writes made through a register that may hold a frame address, on every CFG path (review finding 1;
    the earlier lea_writes followed a `lea` only up to the first branch): {address: [(frame offset or None,
    size or None)]}, offset None when unknown (any frame byte). A frame address stored outside a known frame qword
    or moved out of the general registers fails."""
    state, bad = frame_flow(body, succ, returns)
    require(not bad or returns,
            "%#x: frame addresses stay in general registers and known frame qwords: %r" % (body[0].address, bad))
    out = {}
    for ins in body:
        st = state.get(ins.address)
        if st is None:
            continue
        for base, index, d, size in mem_writes(ins):
            if FAMILY.get(base) == "rsp" and index is None:
                continue                              # direct rsp stores: frame_store reads them from mem_writes
            t = _targets(ins, st, base, index, d)
            if t == ANY:
                out.setdefault(ins.address, []).append((None, None))
            elif t is not None:
                out.setdefault(ins.address, []).extend((x, size) for x in sorted(t))
    return out


def frame_escapes(body, succ):
    """Every way a frame address can reach code or memory outside the function's registers, from the frame flow
    (review finding 1 on b010bcb269: the earlier `rsp_escapes` saw only `lea r,[rsp+d]`, so a derived address such
    as `lea rdi,[r13-0x268]` passed to a call went unseen). Rows (address, carrier, frame offset or None):
    - at each call, every argument register and pushed stack argument that may hold a frame address;
    - at each call, the frame addresses held in frame qwords at or above the lowest frame address passed (the callee
      can read those qwords), repeated until no new address is reached; carrier "qword <offset>";
    - each store whose register source may hold a frame address (carrier "store").
    Offset None (unknown) stands for any frame byte. Frame addresses stored outside a known frame qword already fail
    the flow."""
    state, bad = frame_flow(body, succ)
    require(not bad, "%#x: frame addresses stay in general registers and known frame qwords: %r" % (body[0].address, bad))
    out = []
    for ins in body:
        st = state.get(ins.address)
        if st is None:
            continue
        if ins.mnemonic == "call":
            reached, seen = set(), set()
            for carrier in ARG_REGS + ("pushed",):
                if carrier in st:
                    offs = [None] if st[carrier] == ANY else sorted(st[carrier])
                    out.extend((ins.address, carrier, x) for x in offs)
                    reached.update(offs)
            while reached:
                low = None if None in reached else min(reached)
                more = sorted(k for k in st if isinstance(k, int) and k not in seen and (low is None or k >= low))
                if not more:
                    break
                for k in more:
                    seen.add(k)
                    offs = [None] if st[k] == ANY else sorted(st[k])
                    out.extend((ins.address, "qword %s" % h(k), x) for x in offs)
                    reached.update(offs)
        elif mem_writes(ins):
            value = _stored_value(ins, st)
            if value is not None:
                out.extend((ins.address, "store", x) for x in ([None] if value == ANY else sorted(value)))
    return out


def escape_rows(rows):
    return [[h(at), via, None if d is None else h(d)] for at, via, d in rows]


def frame_flow_record(body, succ):
    """What the frame flow found in one FDE: its register stores into the frame, and the frame qwords that receive
    a frame address."""
    state, _ = frame_flow(body, succ)
    local = frame_writes(body, succ)
    kept = sorted({k for st in state.values() for k in st if isinstance(k, int)})
    _, bad = frame_flow(body, succ, True)
    wide = frame_writes(body, succ, True)
    by = {i.address: i for i in body}
    decided = [[h(at), by[at].op_str] for at in sorted(wide) if wide[at] != local.get(at)]
    return {"register_stores": [[h(at), [[None if o is None else h(o), s] for o, s in w]] for at, w in sorted(local.items())],
            "frame_qwords_holding_frame_addresses": [h(k) for k in kept],
            "writes_if_callees_returned_frame_addresses": decided, "failures_if_callees_returned_frame_addresses": bad}


def frame_store(ins, local, lo, hi):
    """`ins` may write frame bytes [rsp+lo, rsp+hi): directly through rsp (an indexed rsp store counts as any
    byte) or through a register that may hold a frame address (`local`, from frame_writes)."""
    direct = any(FAMILY.get(base) == "rsp" and (index is not None or overlaps(d, size, lo, hi))
                 for base, index, d, size in mem_writes(ins))
    return direct or any(off is None or overlaps(off, size, lo, hi) for off, size in local.get(ins.address, []))


def entry_copies(body):
    """Straight-line copy tracking from the FDE start to the first branch or call: which frame bytes receive
    which pointee bytes of which closure field (the closure pointer arrives in rsi)."""
    import capstone.x86 as x86
    fam = {}
    for name, alias in REGS.items():
        for a in alias:
            fam[a] = name
    regs, copies, sites = {"rsi": ("closure",)}, {}, {}
    for ins in body:
        if ins.mnemonic.startswith("j") or ins.mnemonic in ("call", "ret"):
            break
        ops = ins.operands
        if ins.mnemonic in ("mov", "movups", "movaps", "movupd", "movapd", "movdqu", "movdqa", "movzx") and len(ops) == 2:
            dst, src = ops
            val = None
            if src.type == x86.X86_OP_REG:
                val = regs.get(fam.get(ins.reg_name(src.reg), ins.reg_name(src.reg)))
            elif src.type == x86.X86_OP_MEM and src.mem.base and not src.mem.index:
                base = regs.get(fam.get(ins.reg_name(src.mem.base), ins.reg_name(src.mem.base)))
                if base == ("closure",):
                    val = ("field", src.mem.disp)
                elif base and base[0] == "field":
                    val = ("pointee", base[1], src.mem.disp, src.size)
            if dst.type == x86.X86_OP_REG:
                regs[fam.get(ins.reg_name(dst.reg), ins.reg_name(dst.reg))] = val
                continue
            if (dst.type == x86.X86_OP_MEM and ins.reg_name(dst.mem.base) == "rsp" and not dst.mem.index
                    and val and val[0] == "pointee"):
                require(val[3] == dst.size, "%#x: copy keeps its width" % ins.address)
                copies[dst.mem.disp] = val[1:]
                sites[dst.mem.disp] = ins.address
                continue
        for r in ins.regs_access()[1]:
            regs[fam.get(ins.reg_name(r), ins.reg_name(r))] = None
    return copies, sites


def slot_paths(name, body, by, succ, pred, s, parts, reads, lo, hi):
    """Each read is dominated by the entry store of every part it covers; on every path from such a store to the
    read no instruction stores to that part through rsp or a frame register, rsp moves only by Vault::new's argument
    pushes and their `add rsp,0x10`, and no frame address inside the slot (or unknown) reaches a callee or memory
    (`frame_escapes`); the frame addresses below the slot that do so on those paths are returned."""
    new = BODIES[name]["new_call"]
    pushes = {new - 2: ("push", "rbx"), new - 1: ("push", "rax"), new + 6: ("add", "rsp, 0x10")}
    require({at: (by[at].mnemonic, by[at].op_str) for at in pushes} == pushes and rip_target(by[new]) == 0x64E7B90,
            name + ": Vault::new is called between push rbx; push rax and add rsp,0x10")
    escapes, low, rows, local = frame_escapes(body, succ), set(), [], frame_writes(body, succ)
    for read in reads:
        covered = [(a, b, at) for a, b, at in parts if a < read[1] and read[0] < b]
        require(covered and min(a for a, _, _ in covered) <= read[0] and read[1] <= max(b for _, b, _ in covered),
                name + ": the read at %#x lies inside the slot" % read[2])
        for a, b, store in covered:
            path = on_paths(succ, pred, store, read[2])
            clobber = [h(at) for at in path if at != read[2] and frame_store(by[at], local, a, b)]
            moves = {at for at in path if writes(by[at], {"rsp"}) and by[at].mnemonic != "call"}
            inside = escape_rows(r for r in escapes if r[0] in path and (r[2] is None or lo <= r[2] < hi))
            where = name + ": [rsp+%#x,%#x) from %#x to %#x: " % (a, b, store, read[2])
            require(dominates(succ, s, store, read[2]), where + "the entry store dominates the read")
            require(not clobber, where + "no store over the slot on the paths (clobber %r)" % clobber)
            require(moves <= set(pushes), where + "rsp moves only by Vault::new's pushes (moves %r)" % sorted(map(h, moves)))
            require(not inside, where + "no address inside the slot reaches a callee or memory (inside %r)" % inside)
            low |= {r for r in escapes if r[0] in path and r[2] is not None and r[2] < lo}
        rows.append(h(read[2]))
    return rows, sorted(low)


def slot_provenance(image, name, patches=None):
    """The amount, vault and first-user frame slots a create body's ledger tail reads hold the closure's pointees
    as copied at entry, on every path through either fee tail."""
    import capstone.x86 as x86
    b = BODIES[name]
    s, e, body = insns(image, b["start"], patches, detail=True)
    by = {i.address: i for i in body}
    succ, pred = flow_graph(body)
    copies, sites = entry_copies(body)
    require(copies == ENTRY_COPIES[name], name + ": entry copies %r" % {h(k): v for k, v in copies.items()})
    tail = reach(succ, [b["fee_load"], b["entry"]], {b["stop"]})
    out = {"entry_copies": {h(at): ["closure+%#x" % f, off, size, h(sites[at])] for at, (f, off, size) in sorted(copies.items())},
           "slots": {}}
    for slot, (lo, size, field) in (("amount", (b["amount_at"], 8, 0x78)), ("vault", (VAULT_AT, 20, 0x70)),
                                    ("key0", (b["key0_at"], 20, 0x68))):
        hi = lo + size
        parts = [(d, d + sz, sites[d]) for d, (f, off, sz) in copies.items() if lo <= d < hi]
        require(sorted((d - lo, f, off) for d, (f, off, sz) in copies.items() if lo <= d < hi)
                == sorted((off, field, off) for off in ((0,) if size == 8 else (0, 16))),
                name + ": %s slot [rsp+%#x,%#x) is closure+%#x's pointee, byte for byte" % (slot, lo, hi, field))
        require(sum(b2 - a for a, b2, _ in parts) == size, name + ": the entry copies fill the %s slot" % slot)
        found = sorted(at for at in tail if rsp_load(by[at], lo, hi))
        require(found == TAIL_READS[name][slot], name + ": %s tail reads %r" % (slot, [h(at) for at in found]))
        reads = []
        for at in found:
            mem = [op for op in by[at].operands if op.type == x86.X86_OP_MEM]
            reads.append((mem[0].mem.disp, mem[0].mem.disp + mem[0].size, at))
        rows, low = slot_paths(name, body, by, succ, pred, s, parts, reads, lo, hi)
        out["slots"][slot] = {"frame": [h(lo), h(hi)], "closure_field": h(field), "entry_stores": [h(p[2]) for p in parts],
                              "tail_reads": rows, "escapes_below": escape_rows(low)}
    esc, d, reg, call, callee = A_ESCAPE[name]
    for slot in ("amount", "vault"):
        require(out["slots"][slot]["escapes_below"] == [[h(call), reg, h(d)]],
                name + ": below the %s slot only the A copy reaches a callee or memory" % slot)
    lea = by[esc]
    require((lea.mnemonic, lea.op_str) == ("lea", "%s, [rsp + %#x]" % (reg, d)) and ENTRY_COPIES[name][d][0] == 0x68
            and by[call].mnemonic == "call" and int(by[call].op_str, 16) == callee
            and not [at for at in range(esc + 1, call) if at in by and (writes(by[at], REGS[reg]) or mem_writes(by[at])
                                                                        or by[at].mnemonic.startswith("j"))],
            name + ": the escaped address is the entry copy of A, passed in %s to %#x" % (reg, callee))
    out["a_copy_escape"] = {"lea": [h(esc), lea.op_str], "call": [h(call), h(callee)]}
    out["deposit_arg"] = deposit_arg(name, body, by, succ, pred, s)
    return out


def reg_kept(name, body, by, succ, pred, s, reg, define, use, spill=None, reload=None, slot=None):
    """`reg` holds the value `define` gave it at `use`: `define` dominates `use`, and on the paths between them
    every write to `reg` is either the reload of a frame qword that the dominating spill filled from `reg` (and
    that nothing rewrites in between), or is followed by that reload on every path to `use`. Returns the reuses."""
    if spill is None:
        path = on_paths(succ, pred, define, use) - {use}
        require(dominates(succ, s, define, use) and not [at for at in path if writes(by[at], REGS[reg])],
                name + ": %s keeps its value from %#x to %#x" % (reg, define, use))
        return []
    local = frame_writes(body, succ)
    first = on_paths(succ, pred, define, spill) - {spill}
    second = on_paths(succ, pred, spill, reload) - {reload}
    require(dominates(succ, s, define, spill) and dominates(succ, s, spill, reload)
            and not [at for at in first if writes(by[at], REGS[reg])]
            and not [at for at in second if frame_store(by[at], local, slot, slot + 8)
                     or (writes(by[at], {"rsp"}) and by[at].mnemonic != "call")]
            and not [r for r in frame_escapes(body, succ) if r[0] in second and (r[2] is None or r[2] < slot + 8)],
            name + ": %s holds its value until the spill, and [rsp+%#x] holds it until the reload" % (reg, slot))
    reuse = sorted(at for at in on_paths(succ, pred, define, use) - {use, reload} if writes(by[at], REGS[reg]))
    require(dominates(succ, s, define, use)
            and not [at for at in reuse if use in reach(succ, succ[at], {reload})],
            name + ": every reuse of %s reaches %#x only through the reload" % (reg, use))
    return reuse


def disp_text(value):
    return "%d" % value if value < 10 else "%#x" % value             # Capstone prints values below 10 in decimal


def deposit_arg(name, body, by, succ, pred, s):
    """Vault::new's r9 is the closure pointer the body received in rsi: kept in rbp (inner) or r13 (arm), spilled
    to a frame qword, and reloaded after the register is reused."""
    c, dep = CHAINS[name], DEPOSIT[name]
    reg, slot = dep["reg"], dep["slot"]
    e0, keep, reload, arg = by[c["entry"][0]], by[dep["keep"]], by[dep["reload"]], by[dep["arg"]]
    new = BODIES[name]["new_call"]
    require([(i.mnemonic, i.op_str) for i in (e0, keep, reload, arg)] == [
        ("mov", reg + ", rsi"), ("mov", "qword ptr [rsp + %s], %s" % (disp_text(slot), reg)),
        ("mov", "%s, qword ptr [rsp + %s]" % (reg, disp_text(slot))), ("mov", "r9, " + reg)]
            and arg.address + arg.size == new - 2, name + ": keep, spill, reload, then r9 right before Vault::new's pushes")
    reuse = reg_kept(name, body, by, succ, pred, s, reg, e0.address, arg.address, keep.address, reload.address, slot)
    require(reuse, name + ": %s is reused between the spill and the reload" % reg)
    return {"keep": [h(e0.address), e0.op_str], "spill": [h(keep.address), keep.op_str],
            "reuse": [[h(at), by[at].op_str] for at in reuse], "reload": [h(reload.address), reload.op_str],
            "r9": [h(arg.address), arg.op_str]}


def vault_new_deposit(image, patches=None):
    """Vault::new reads its deposit as qword [r9+0x40] and passes it unchanged in rcx to the move core, which it
    reaches only when 0x5f5e0ff < deposit < 0x0ccccccccccccccc."""
    v = DEPOSIT_SITES
    s, e, body = insns(image, VAULT_NEW, patches, detail=True)
    by = {i.address: i for i in body}
    succ, pred = flow_graph(body)
    head = [i for i in body if i.address < v["load"]]
    load, move, call = by[v["load"]], by[v["move"]], by[v["call"]]
    require(all(not i.mnemonic.startswith("j") and i.mnemonic != "call" and not writes(i, REGS["r9"]) for i in head)
            and (load.mnemonic, load.op_str) == ("mov", "rax, qword ptr [r9 + 0x40]"),
            "Vault::new: straight line to mov rax,[r9+0x40] with r9 as received")
    bound, hcmp, hjae, lcmp, lja = (by[v[k]] for k in ("bound", "high_cmp", "high_jae", "low_cmp", "low_ja"))
    require([(i.mnemonic, i.op_str) for i in (bound, hcmp, hjae, lcmp, lja)] == [
        ("movabs", "r11, 0xccccccccccccccc"), ("cmp", "rax, r11"), ("jae", "0x44ae376"), ("cmp", "rax, 0x5f5e0ff"),
        ("ja", "%#x" % v["cont"])], "Vault::new: deposit bounds")
    require((move.mnemonic, move.op_str) == ("mov", "rcx, rax") and call.mnemonic == "call"
            and rip_target(call) == SLOT_MOVE, "Vault::new: rcx = rax, then call [0x64e7bb0]")
    path = on_paths(succ, pred, load.address, move.address) - {move.address}
    require(dominates(succ, s, load.address, move.address) and not [at for at in path if writes(by[at], REGS["rax"])]
            and not [at for at in range(move.address + 1, call.address) if at in by and writes(by[at], REGS["rcx"])],
            "Vault::new: rax keeps the loaded word to rcx and the move-core call")
    require(dominates(succ, s, lcmp.address, call.address) and dominates(succ, s, v["cont"], call.address),
            "Vault::new: the bounds and %#x lie on every path to the move core" % v["cont"])
    require(pred.get(v["cont"]) == [lja.address],
            "Vault::new: %#x is entered only from the ja past both bounds (predecessors %r)"
            % (v["cont"], [h(a) for a in pred.get(v["cont"], [])]))
    import capstone.x86 as x86
    r9_reads = sorted({op.mem.disp for i in body if i.address < v["overwrite"] for op in i.operands
                       if op.type == x86.X86_OP_MEM and op.mem.base and i.reg_name(op.mem.base) == "r9"})
    over = by[v["overwrite"]]
    require((over.mnemonic, over.op_str) == ("mov", "r9, qword ptr [rsp + 0x320]")
            and not [i for i in body if i.address < v["overwrite"] and writes(i, REGS["r9"])],
            "Vault::new: r9 is the closure until it is reloaded from the first stack argument")
    r10 = [(i.address, i.op_str) for i in body if any(op.type == x86.X86_OP_MEM and op.mem.base
                                                      and i.reg_name(op.mem.base) == "r10" for op in i.operands)]
    require([op for _, op in r10] == ["xmm2, xmmword ptr [r10]", "esi, dword ptr [r10 + 0x10]"]
            and [i.address for i in body if writes(i, REGS["r10"])] == [0x44AE331],
            "Vault::new: rsi (kept in r10) is read only as the 20-byte vault address")
    return {"load": [h(load.address), load.op_str], "bounds": [[h(i.address), i.mnemonic, i.op_str] for i in (bound, hcmp, hjae, lcmp, lja)],
            "move": [h(move.address), move.op_str], "call": [h(call.address), h(SLOT_MOVE)],
            "closure_reads": [h(d) for d in r9_reads], "rsi_reads": [[h(at), op] for at, op in r10]}


def outer_word(image, name, patches=None):
    """In the outer, closure+0x40 (Vault::new's deposit word) and the word closure+0x78 points at (the body's
    amount slot) are two loads of qword [rbx+0x40], rbx being the outer's incoming rcx at both, and neither frame
    copy is rewritten before the wrapper call."""
    c = CHAINS[name]
    s, e, body = insns(image, c["outer"], patches, detail=True)
    require(s == c["outer"], name + ": outer FDE")
    by = {i.address: i for i in body}
    succ, pred = flow_graph(body)
    at = {k: s + off for k, off in OUTER_WORD.items()}
    got = [(by[at[k]].mnemonic, by[at[k]].op_str) for k in ("load", "store", "wide", "wide_store", "lea", "ptr")]
    require(got == [("mov", "rcx, qword ptr [rbx + 0x40]"), ("mov", "qword ptr [rsp + 0x120], rcx"),
                    ("movups", "xmm0, xmmword ptr [rbx + 0x40]"), ("movaps", "xmmword ptr [rsp + 0xc0], xmm0"),
                    ("lea", "rax, [rsp + 0x120]"), ("mov", "qword ptr [rsp + 0xf8], rax")], name + ": outer word copies %r" % got)
    call = c["call"]
    got = [(by[at[k]].mnemonic, by[at[k]].op_str) for k in ("action", "spill", "reload")]
    require(got == [("mov", "rbx, rcx"), ("mov", "qword ptr [rsp + 0x10], rbx"), ("mov", "rbx, qword ptr [rsp + 0x10]")],
            name + ": rbx = the incoming rcx, spilled to [rsp+0x10] and reloaded %r" % got)
    reg_kept(name, body, by, succ, pred, s, "rbx", at["action"], at["load"])
    reuse = reg_kept(name, body, by, succ, pred, s, "rbx", at["action"], at["wide"], at["spill"], at["reload"], 0x10)
    require(not [i.address for i in body for base, index, d, size in mem_writes(i) if base == "rbx" or index == "rbx"],
            name + ": the outer stores nothing through rbx")
    rows, local, escapes = [], frame_writes(body, succ), frame_escapes(body, succ)
    for store, lo, hi, own in ((at["store"], 0x120, 0x128, [[h(at["ptr"]), "store", h(0x120)]]),
                               (at["wide_store"], 0xC0, 0xC8, []), (at["ptr"], 0xF8, 0x100, [])):
        path = on_paths(succ, pred, store, call) - {call}
        inside = escape_rows(r for r in escapes if r[0] in path and (r[2] is None or lo <= r[2] < hi))
        require(dominates(succ, s, store, call) and not [i for i in path if frame_store(by[i], local, lo, hi)]
                and inside == own, name + ": [rsp+%#x] is not rewritten before the wrapper call, and only the "
                "closure's pointer to it reaches a callee or memory (%r)" % (lo, inside))
        below = escape_rows(r for r in escapes if r[0] in path and r[2] is not None and r[2] < lo)
        rows.append({"store": h(store), "frame": h(lo), "escapes_below": below})
    require(not [i for i in on_paths(succ, pred, at["load"], at["store"]) - {at["store"]} if writes(by[i], REGS["rcx"])]
            and at["lea"] + by[at["lea"]].size == at["ptr"], name + ": rcx and rax carry the word and its address")
    return {"action": [h(at["action"]), "rbx = rcx"], "loads": [h(at["load"]), h(at["wide"])],
            "rbx_reuse": [[h(i), by[i].op_str] for i in reuse], "stores": rows, "closure_base": "rsp+0x80", "call": h(call)}


def rewrite(originals, at, old, new):
    """A control that rewrites the bytes `old` (hex) at `at` with `new`: the original bytes join `originals`
    (asserted before any control runs) and the patch is returned."""
    old, new = bytes.fromhex(old), bytes.fromhex(new)
    require(len(old) == len(new), "%#x: a rewrite keeps the length" % at)
    originals.update({at + k: v for k, v in enumerate(old)})
    return {at + k: v for k, v in enumerate(new)}


def slot_controls(image):
    """Review follow-up (frame slots): each control changes one to ten bytes of the real code and must fail the
    check it targets with the condition it names."""
    originals = {0x559B7E8: 0x00, 0x559B7E9: 0x01, 0x559AD8A: 0x40, 0x559AD8B: 0x01, 0x559B803: 0x50, 0x559E93D: 0x78,
                 0x2C3D718: 0x88, 0x559B1BD: 0x10, 0x559AEB5: 0x28, 0x559AEB6: 0x02, 0x2C3D950: 0x30, 0x44AE4A9: 0xED,
                 0x44AE34A: 0x40, 0x54A47B7: 0x28, 0x2BDD8D5: 0x40, 0x559B822: 0x48, 0x559B823: 0x02, 0x559AF57: 0x48,
                 0x559AF58: 0x01, 0x559AF5B: 0x66, 0x559AF5C: 0x0F, 0x559AF5D: 0x10, 0x559AF5E: 0x42, 0x559AF5F: 0x10,
                 0x559B501: 0xE8, 0x559B0FF: 0x35, 0x559B100: 0x0F, 0x44AE3F7: 0x85, 0x44AE3F8: 0x00, 0x44AE3F9: 0x00,
                 0x44AE3FA: 0x00, 0x54A45C9: 0xF5}
    body = lambda name, patch: (lambda: slot_provenance(image, name, patch))  # noqa: E731
    clobber, moves, inside = "no store over the slot on the paths", "rsp moves only by Vault::new's pushes", \
        "no address inside the slot reaches a callee or memory"
    derived = rewrite(originals, 0x559AFA0, "488dbc2440010000", "498dbd98fdffff90")
    rows = [
        ("inner_a: movaps [rsp+0x100],xmm0 (0x559b7e4) -> [rsp+0xb0], a store over the amount slot on its path", clobber,
         body("inner_a", {0x559B7E8: 0xB0, 0x559B7E9: 0x00})),
        ("inner_a: the same store -> [rsp+0x90], over the vault slot", clobber, body("inner_a", {0x559B7E8: 0x90, 0x559B7E9: 0x00})),
        ("inner_a: the same store -> [rsp+0x210], over the first-user slot", clobber,
         body("inner_a", {0x559B7E8: 0x10, 0x559B7E9: 0x02})),
        ("inner_a: lea rsi,[rsp+0x140] (0x559ad86) -> [rsp+0xb8], the amount slot's address leaves on its path", inside,
         body("inner_a", {0x559AD8A: 0xB8, 0x559AD8B: 0x00})),
        ("inner_a: lea rdx,[rsp+0x50] (0x559b7ff) -> [rsp+0x58], not the A copy",
         "only the A copy reaches a callee or memory", body("inner_a", {0x559B803: 0x58})),
        ("inner_a: lea rdi,[rsp+0x140] (0x559afa0) -> lea rdi,[r13-0x268]; nop. r13 = rsp+0x320 (0x559af14), so the "
         "call at 0x559afa8 receives rsp+0xb8, the amount slot, through a derived register (review finding 1 on "
         "b010bcb269)", inside, body("inner_a", derived)),
        ("inner_b: entry mov rdx,[rsi+0x78] (0x559e93a) reads closure +0x70, the vault pointer", "entry copies",
         body("inner_b", {0x559E93D: 0x70})),
        ("arm: entry mov [rsp+0x88],rdx (0x2c3d714) -> [rsp+0x80]", "entry copies", body("arm", {0x2C3D718: 0x80})),
        ("inner_a: add rsp,0x10 after Vault::new (0x559b1ba) -> add rsp,0x18: fails the push/call/add pattern, not the "
         "rsp-move condition (review finding 2)", "Vault::new is called between push rbx; push rax and add rsp,0x10",
         body("inner_a", {0x559B1BD: 0x18})),
        ("inner_a: sub rax,1 (0x559b4ff) -> sub rsp,1 on the tail path (0x559b501 e8 -> ec; review finding 2, T1a)", moves,
         body("inner_a", {0x559B501: 0xEC})),
        ("inner_a: mov [rsp+0x228],r9 (0x559aeb1) -> [rsp+0x10], over the closure spill before its reload",
         "holds it until the reload", body("inner_a", {0x559AEB5: 0x10, 0x559AEB6: 0x00})),
        ("arm: mov [rsp+0x30],rbp (0x2c3d94c) -> [rsp+8], over the closure spill before its reload",
         "holds it until the reload", body("arm", {0x2C3D950: 0x08})),
        ("inner_a: je 0x559c038 (0x559b0fd) -> je 0x559b1af, a path from a reuse of rbp to mov r9,rbp that skips the "
         "reload (0x559b0ff 35 -> ac, 0x559b100 0f -> 00; review finding 2, T3)", "reaches 0x559b1af only through the reload",
         body("inner_a", {0x559B0FF: 0xAC, 0x559B100: 0x00})),
        ("Vault::new: xor ebp,ebp (0x44ae4a8) -> xor eax,eax between the deposit load and mov rcx,rax",
         "rax keeps the loaded word", lambda: vault_new_deposit(image, {0x44AE4A9: 0xC0})),
        ("Vault::new reads [r9+0x38], not [r9+0x40] (0x44ae347)", "straight line to mov rax,[r9+0x40]",
         lambda: vault_new_deposit(image, {0x44AE34A: 0x38})),
        ("Vault::new: jmp 0x44ae480 (0x44ae3f6) -> jmp 0x44ae3bc, a second way into the move-core block that skips both "
         "bounds (0x44ae3f7..fa -> c1 ff ff ff; review finding 2, T5)", "is entered only from the ja past both bounds",
         lambda: vault_new_deposit(image, {0x44AE3F7: 0xC1, 0x44AE3F8: 0xFF, 0x44AE3F9: 0xFF, 0x44AE3FA: 0xFF})),
        ("inner_a outer: mov [rsp+0x128],rcx (0x54a47b3) -> [rsp+0x120], over the amount word before the call",
         "[rsp+0x120] is not rewritten", lambda: outer_word(image, "inner_a", {0x54A47B7: 0x20})),
        ("arm outer: movups xmm0,[rbx+0x40] (0x2bdd8d2) reads [rbx+0x48]", "outer word copies",
         lambda: outer_word(image, "arm", {0x2BDD8D5: 0x48})),
        ("inner_a outer: mov rbp,rsi (0x54a45c7) -> mov rbx,rsi, an rbx rewrite between outer+0x11 and the first "
         "[rbx+0x40] load at +0x119 (0x54a45c9 f5 -> f3; review finding 2)", "rbx keeps its value from",
         lambda: outer_word(image, "inner_a", {0x54A45C9: 0xF3})),
        ("inner_a: movupd [rsp+0x248],xmm0 (0x559b81d) -> [rsp+0xb0], over the amount slot (review finding 1: a movupd "
         "store)", clobber, body("inner_a", {0x559B822: 0xB0, 0x559B823: 0x00})),
        ("inner_a: lea rdx,[rsp+0x148] (0x559af53) -> [rsp+0x208], so movupd [rdx],xmm0 (0x559af60) writes "
         "[rsp+0x208,0x218) over the first-user slot through a frame register (review findings 1 and 2)", clobber,
         body("inner_a", {0x559AF57: 0x08, 0x559AF58: 0x02})),
        ("the same, with movupd xmm0,[rdx+0x10] (0x559af5b) replaced by jmp 0x559af60 and a nop: a branch between the "
         "lea and the store (review finding 1: the frame flow follows the CFG)", clobber,
         body("inner_a", {0x559AF57: 0x08, 0x559AF58: 0x02, 0x559AF5B: 0xEB, 0x559AF5C: 0x03, 0x559AF5D: 0x0F,
                          0x559AF5E: 0x1F, 0x559AF5F: 0x00}))]
    return run_controls(image, originals, rows, "frame-slot")

def run(write):
    image = load_image()
    require(hashlib.sha256(image.blob).hexdigest() == SHA, "digest")
    static = statics(image)
    static["fee_branch"] = {name: fee_branch(image, name) for name in BODIES}
    static["vault_new_result"] = {name: new_result_branch(image, name) for name in BODIES}
    static["mode_word"] = mode_word(image)
    static["flag_domain"] = flag_domain(image)
    static["slot_provenance"] = {name: slot_provenance(image, name) for name in CHAINS}
    static["vault_new_deposit"] = vault_new_deposit(image)
    static["outer_word"] = {name: outer_word(image, name) for name in CHAINS}
    static["frame_flow"] = {}
    for name in CHAINS:
        for kind, start in (("body", BODIES[name]["start"]), ("wrapper", CHAINS[name]["wrapper"]),
                            ("outer", CHAINS[name]["outer"])):
            s, e, body = insns(image, start, detail=True)
            static["frame_flow"]["%s/%s" % (name, kind)] = frame_flow_record(body, flow_graph(body)[0])
    s, e, body = insns(image, VAULT_NEW, detail=True)
    static["frame_flow"]["vault_new"] = frame_flow_record(body, flow_graph(body)[0])
    flag_runs = {name: flag_test_runs(image, name) for name in BODIES}
    for name, row in flag_runs.items():
        check_flag_runs(name, row)
    head = pattern("state-head", 0x80)
    a, b = struct.unpack_from("<Q", head, 0x28)[0], struct.unpack_from("<Q", head, 8)[0]
    CONTEXT[(a, b)] = context_id(image, 2, a, b, 0)
    bodies = {}
    for name in BODIES:
        for amount in AMOUNTS:
            row = body_run(image, name, amount)
            row["serializer"] = serialize(image, bytes.fromhex(row["sinks"][0]["delta"]))
            check_body(name, amount, row, row["serializer"])
            bodies["%s/%#x" % (name, amount)] = row
    for name in BODIES:
        for amount in AMOUNTS:
            row = body_run(image, name, amount, fee_path=True)
            row["serializer"] = serialize(image, bytes.fromhex(row["sinks"][0]["delta"]))
            check_body(name, amount, row, row["serializer"], FEE)
            bodies["%s/fee/%#x" % (name, amount)] = row
    zero = body_run(image, "inner_a", AMOUNTS[0], state_tag=0)
    require(not [c for c in zero["calls"] if c[0] == "hash"] and zero["sinks"][0]["hash"] == "00" * 32,
            "state dword 0: no 0x421dc00 call, 32 zero bytes")
    bodies["inner_a/state_tag_0"] = zero
    ok, err = vault_new_tail(image, NICHE + 4), vault_new_tail(image, EMPTY)
    check_vault_new(ok, err)
    doc = {"target_sha256": SHA, "static": static, "bodies": bodies, "vault_new": {"ok": ok, "err": err},
           "flag_test_runs": flag_runs, "controls": controls(image), "flag_domain_controls": flag_controls(image),
           "slot_controls": slot_controls(image)}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if write:
        path.write_text(text)
    else:
        require(path.read_text() == text, "records.json reproduces byte for byte")
    print("ok: %d create-vault runs (fee 10000.0 on the flag-0 tail, 0.0 on the other), %d flag-test runs (only 0 "
          "takes the flag-0 side), Vault::new Ok/Err tails, %d/%d controls detected; flag domain {0} on all %d "
          "chains (non-zero tail unreachable), %d/%d flag-domain controls detected; amount, vault and first-user "
          "slots are entry copies of closure +0x78/+0x70/+0x68 unchanged to both tails in %d bodies, Vault::new's "
          "deposit is closure +0x40, %d/%d frame-slot controls detected"
          % (len(bodies), sum(r["values_run"] for r in flag_runs.values()),
             sum(1 for r in doc["controls"] if r[1]), len(doc["controls"]), len(static["flag_domain"]["chains"]),
             sum(1 for r in doc["flag_domain_controls"] if r[2]), len(doc["flag_domain_controls"]),
             len(static["slot_provenance"]), sum(1 for r in doc["slot_controls"] if r[2]), len(doc["slot_controls"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
