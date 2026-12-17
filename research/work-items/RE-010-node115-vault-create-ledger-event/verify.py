#!/usr/bin/env python3
"""RE-010 #3925 #115: which ledger event the create-vault bodies record, and what Vault::new (0x44ae320) does
with the move core's vaultDeposit.

Review correction: the vaultCreate `fee` (+0x10) is 10000.0 on the path where the flag byte that is also
Vault::new's r8 is zero (the path that charges 0x2540be400), and 0.0 when it is non-zero. The first version ran
only the non-zero path's tail and called the fee a constant 0.0.

Review correction 2: the flag test compares the whole byte with zero. `static.fee_branch` records each test
instruction and its `je`, and `flag_test_runs` runs those two real instructions for all 256 byte values: only 0
reaches the flag-0 side (2 and 0x80 included in the non-zero side).

Static reads plus interpretation of the real #115 bytes with tools/x86_115.py. The target is never executed.
`--write` regenerates records.json; the default mode recomputes everything and requires equality.
"""
import argparse
import hashlib
import json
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
        stores = [h(i.address) for i in body if i.address in on_path for op in i.operands
                  if op.type == x86.X86_OP_MEM and op.access & 2 and i.reg_name(op.mem.base) == "rsp"
                  and op.mem.disp <= 0x18 < op.mem.disp + op.size]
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
    covering = [h(i.address) for i in rest for op in i.operands if op.type == x86.X86_OP_MEM and op.access & 2
                and i.reg_name(op.mem.base) == "rsp" and op.mem.disp < 0xD0 and 0xC8 < op.mem.disp + op.size]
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


def run(write):
    image = load_image()
    require(hashlib.sha256(image.blob).hexdigest() == SHA, "digest")
    static = statics(image)
    static["fee_branch"] = {name: fee_branch(image, name) for name in BODIES}
    static["vault_new_result"] = {name: new_result_branch(image, name) for name in BODIES}
    static["mode_word"] = mode_word(image)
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
           "flag_test_runs": flag_runs, "controls": controls(image)}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if write:
        path.write_text(text)
    else:
        require(path.read_text() == text, "records.json reproduces byte for byte")
    print("ok: %d create-vault runs (fee 10000.0 on the flag-0 tail, 0.0 on the other), %d flag-test runs (only 0 "
          "takes the flag-0 side), Vault::new Ok/Err tails, %d/%d controls detected"
          % (len(bodies), sum(r["values_run"] for r in flag_runs.values()),
             sum(1 for r in doc["controls"] if r[1]), len(doc["controls"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
