#!/usr/bin/env python3
"""Verify the RE-011 caller census of the node #115 state reads 0x3d48970/0x3d48700.

Static only: the pinned ELF is parsed and decoded with Capstone, never run.

1. Census. Every 4-byte field of .text whose rel32 resolves to a read is
   located in the linear decode of its FDE and must be the operand of a direct
   call. No .rela.dyn/.rela.plt entry has a read as addend, and no branch of the
   functions around the reads enters them. The calls must be exactly those in
   records.json.
2. Result buffer. Over direct edges (fall-through and direct jumps) rdi has
   one definition reaching each call: `lea rdi, [rsp + X]`, `mov rdi, rsp`, or
   `mov rdi, reg` whose own reaching definitions are all `lea reg, [rsp + X]`
   with one X. Jump-table and unwind edges are not resolved; for the register
   form the edge-less instructions where the search ends are counted.
3. Tag dispatch. From the return address a small evaluator runs the caller
   with only result words known (the tag; for errors also the sub-tag and the
   message capacity) and stops at the first branch on any other value, call,
   return, indirect jump or rsp write. The exits and tested branches of every
   input must equal records.json.
4. Sort and agreement. The absent/found split of each call (the first test
   at which the two paths part) must give FAMILIES. For every call, both
   errors with a message free it through GOT 0x64df4a0 (0x635de30), empty
   messages are not freed, the sub-tag 2 arm (an indirect call) is taken by no
   reachable result, and every pair of reachable results parts at a common tag
   test (absent/found excepted at the two branchless selects, whose
   instructions and constant 0x4585a0 are checked as FACTS).
5. Controls. Per call: the call opcode changed to jmp, one rel32 byte
   changed, and the first conditional jump after the call inverted, each on
   the call's FDE; one byte of every fact and of the constant. Each must be
   caught.

    python3 verify.py [--write]
"""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone
import numpy
from capstone import x86 as cx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

READS = {0x3D48970: "account", 0x3D48700: "storage"}
# call sites already covered by RE-011-node115-state-read-tags
KNOWN = {0x43C89D4, 0x43C8A5E, 0x43C8FA8, 0x433BFD7, 0x433C075, 0x433C105}
RECORDS = HERE / "records.json"
# result words given to the evaluator: offset in the result -> qword
INPUTS = {
    "absent": {0: 0},
    "found": {0: 1},
    "error3": {0: 2, 8: 3, 16: 0x20},
    "error3-empty": {0: 2, 8: 3, 16: 0},
    "error4": {0: 2, 8: 4, 16: 0x20},
    "error4-empty": {0: 2, 8: 4, 16: 0},
}
# words the reads never return (RE-011-node115-state-read-tags): tags above 2, error sub-tags 0, 1, 2 and 5
PROBES = {
    "tag3": {0: 3},
    "tag2^32": {0: 1 << 32},
    "tag2^32+1": {0: (1 << 32) + 1},
    "tag2^32+2": {0: (1 << 32) + 2},
    "sub0": {0: 2, 8: 0, 16: 0x20},
    "sub1": {0: 2, 8: 1, 16: 0x20},
    "sub2": {0: 2, 8: 2, 16: 0x20},
    "sub5": {0: 2, 8: 5, 16: 0x20},
}
BUDGET = 96

PARENT = {}
for _x in "abcd":
    for _n in (_x + "l", _x + "h", _x + "x", "e" + _x + "x", "r" + _x + "x"):
        PARENT[_n] = "r" + _x + "x"
for _x in ("si", "di", "bp", "sp"):
    for _n in (_x + "l", _x, "e" + _x, "r" + _x):
        PARENT[_n] = "r" + _x
for _i in range(8, 16):
    for _n in ("r%db" % _i, "r%dw" % _i, "r%dd" % _i, "r%d" % _i):
        PARENT[_n] = "r%d" % _i
FLAGS = {"rflags", "eflags", "flags"}
JCC = {
    cx.X86_INS_JE: lambda c, z, s, o: z, cx.X86_INS_JNE: lambda c, z, s, o: not z,
    cx.X86_INS_JB: lambda c, z, s, o: c, cx.X86_INS_JAE: lambda c, z, s, o: not c,
    cx.X86_INS_JBE: lambda c, z, s, o: c or z, cx.X86_INS_JA: lambda c, z, s, o: not (c or z),
    cx.X86_INS_JS: lambda c, z, s, o: s, cx.X86_INS_JNS: lambda c, z, s, o: not s,
    cx.X86_INS_JL: lambda c, z, s, o: s != o, cx.X86_INS_JGE: lambda c, z, s, o: s == o,
    cx.X86_INS_JLE: lambda c, z, s, o: z or s != o, cx.X86_INS_JG: lambda c, z, s, o: not z and s == o,
    cx.X86_INS_JO: lambda c, z, s, o: o, cx.X86_INS_JNO: lambda c, z, s, o: not o,
}


class Fail(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Fail(what)


def decoder():
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    return cs


CS = decoder()


def decode(img, blob, start, end):
    rows = {}
    at = start
    for insn in CS.disasm(bytes(blob[img.offset(start):img.offset(end)]), start):
        rows[insn.address] = insn
        at = insn.address + insn.size
    require(at == end, "linear decode of FDE %#x..%#x stops at %#x" % (start, end, at))
    return rows


def field_hits(img, blob, lo, hi):
    """Addresses in [lo, hi) of .text whose 4 bytes, read as rel32 ending at +4, resolve to a read."""
    text = img.named[".text"]
    lo, hi = max(lo, text["address"]), min(hi, text["address"] + text["size"])
    raw = numpy.frombuffer(bytes(blob[img.offset(lo):img.offset(hi)]), dtype=numpy.uint8)
    out = []
    if len(raw) < 4:
        return out
    word = (raw[:-3].astype(numpy.int64) | raw[1:-2].astype(numpy.int64) << 8 | raw[2:-1].astype(numpy.int64) << 16
            | raw[3:].astype(numpy.int64) << 24)
    word = numpy.where(word >= 1 << 31, word - (1 << 32), word)
    resolved = numpy.arange(len(word), dtype=numpy.int64) + (lo + 4) + word
    for target in READS:
        out.extend(int(i) + lo for i in numpy.nonzero(resolved == target)[0])
    return sorted(out)


def classify_field(img, blob, va, cache):
    """What the 4 bytes at va are inside the decode of their FDE."""
    try:
        start, end = img.fde(va)
    except X.EvidenceError:
        return {"field": va, "kind": "outside FDEs"}
    if (start, end) not in cache:
        cache[(start, end)] = decode(img, blob, start, end)
    rows = cache[(start, end)]
    for back in range(0, 16):
        insn = rows.get(va - back)
        if insn is None or insn.address + insn.size <= va:
            continue
        rec = {"field": va, "fde": [start, end], "insn": insn.address, "text": "%s %s" % (insn.mnemonic, insn.op_str)}
        ops = insn.operands
        if insn.id in (cx.X86_INS_CALL, cx.X86_INS_JMP) or insn.group(capstone.CS_GRP_JUMP):
            if ops and ops[0].type == cx.X86_OP_IMM and ops[0].imm in READS and va == insn.address + insn.size - 4:
                rec["kind"] = "call" if insn.id == cx.X86_INS_CALL else "branch"
                rec["target"] = ops[0].imm
                return rec
        if insn.disp_offset and va == insn.address + insn.disp_offset and any(
                o.type == cx.X86_OP_MEM and o.mem.base == cx.X86_REG_RIP for o in ops):
            rec["kind"] = "rip-relative"
            return rec
        rec["kind"] = "not a reference"
        return rec
    return {"field": va, "fde": [start, end], "kind": "no instruction"}


def census(img, blob, lo, hi):
    cache = {}
    return [classify_field(img, blob, va, cache) for va in field_hits(img, blob, lo, hi)], cache


def neighbour_branches(img, blob):
    """Branches into a read from the functions within 0x200 bytes of it (rel8 forms included)."""
    out = []
    for target in READS:
        va = target - 0x200
        while va < target + 0x200:
            start, end = img.fde(va)
            for insn in decode(img, blob, start, end).values():
                ops = insn.operands
                if (insn.id == cx.X86_INS_CALL or insn.group(capstone.CS_GRP_JUMP)) and ops and \
                        ops[0].type == cx.X86_OP_IMM and ops[0].imm == target:
                    out.append(insn.address)
            va = end
            while True:
                try:
                    img.fde(va)
                    break
                except X.EvidenceError:
                    va += 1
    return out


def relocation_refs(img):
    out = []
    for name in (".rela.dyn", ".rela.plt"):
        sec = img.named.get(name)
        if not sec:
            continue
        for at in range(sec["offset"], sec["offset"] + sec["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", img.blob, at)
            if addend in READS:
                out.append((name, slot, info & 0xFFFFFFFF, addend))
    return out


def writes(insn):
    return {insn.reg_name(r) for r in insn.regs_access()[1]}


def mem_rsp(op):
    return op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RSP and op.mem.index == 0 and op.mem.segment == 0


def predecessors(rows):
    """Direct edges only: fall-through and direct jumps (jump tables and unwind edges are not resolved)."""
    order = sorted(rows)
    preds = {}
    for i, va in enumerate(order):
        insn = rows[va]
        ops = insn.operands
        if insn.id not in (cx.X86_INS_JMP, cx.X86_INS_RET, cx.X86_INS_UD2) and i + 1 < len(order):
            preds.setdefault(order[i + 1], []).append(va)
        if (insn.id == cx.X86_INS_JMP or insn.group(capstone.CS_GRP_JUMP)) and ops and ops[0].type == cx.X86_OP_IMM:
            preds.setdefault(ops[0].imm, []).append(va)
    return preds


def reaching(rows, preds, at, reg):
    """Writes of reg that reach `at` over direct edges, and the edge-less instructions the search ends at."""
    defs, ends, seen, work = set(), set(), set(), [at]
    while work:
        va = work.pop()
        ps = preds.get(va, [])
        if not ps:
            ends.add(va)
        for p in ps:
            if p in seen:
                continue
            seen.add(p)
            if reg in {PARENT.get(n) for n in writes(rows[p])}:
                defs.add(p)
            else:
                work.append(p)
    return defs, ends


def buffer_offset(rows, preds, call):
    defs, ends = reaching(rows, preds, call, "rdi")
    require(len(defs) == 1 and not ends, "rdi of call %#x: %d direct definitions, %d unresolved entries" % (
        call, len(defs), len(ends)))
    insn = rows[defs.pop()]
    ops = insn.operands
    if insn.id == cx.X86_INS_LEA and mem_rsp(ops[1]):
        return ops[1].mem.disp, {"rdi": "%s %s" % (insn.mnemonic, insn.op_str), "at": insn.address}
    if insn.id == cx.X86_INS_MOV and ops[1].type == cx.X86_OP_REG:
        src = insn.reg_name(ops[1].reg)
        if src == "rsp":
            return 0, {"rdi": "mov rdi, rsp", "at": insn.address}
        defs, ends = reaching(rows, preds, insn.address, src)
        offsets = set()
        for d in defs:
            r = rows[d]
            require(r.id == cx.X86_INS_LEA and mem_rsp(r.operands[1]),
                    "%s for call %#x written at %#x by %s %s" % (src, call, d, r.mnemonic, r.op_str))
            offsets.add(r.operands[1].mem.disp)
        require(len(offsets) == 1, "%s for call %#x is set to %d rsp offsets" % (src, call, len(offsets)))
        return offsets.pop(), {"rdi": "%s %s" % (insn.mnemonic, insn.op_str), "at": insn.address,
                               "register_defs": sorted(defs), "unresolved_entries": len(ends)}
    raise Fail("rdi for call %#x set by %s %s" % (call, insn.mnemonic, insn.op_str))


def flag_bits(kind, a, b, width):
    mask = (1 << (8 * width)) - 1
    sign = 1 << (8 * width - 1)
    a &= mask
    b &= mask
    if kind == cx.X86_INS_CMP:
        r = (a - b) & mask
        return a < b, r == 0, bool(r & sign), bool((a ^ b) & (a ^ r) & sign)
    r = a & b
    return False, r == 0, bool(r & sign), False


def evaluate(rows, ret, buf, words, relative):
    """Exit and tested branches when only `words` (result offset -> qword) are known."""
    regs, flags, path, seen, setter = {}, None, [], set(), None
    mem = {buf + k: v for k, v in words.items()}
    va = ret

    def value(insn, op):
        if op.type == cx.X86_OP_IMM:
            return op.imm
        if op.type == cx.X86_OP_REG:
            name = insn.reg_name(op.reg)
            v = regs.get(PARENT.get(name))
            if v is None:
                return None
            return (v >> 8) & 0xFF if name in ("ah", "bh", "ch", "dh") else v & ((1 << (8 * op.size)) - 1)
        if mem_rsp(op) and op.mem.disp in mem:
            return mem[op.mem.disp] & ((1 << (8 * op.size)) - 1)
        return None

    for _ in range(BUDGET):
        insn = rows.get(va)
        if insn is None:
            return {"exit": "undecoded", "at": va}, path
        key = (va, tuple(sorted(regs.items())), flags)
        if key in seen:
            return {"exit": "loop", "at": va}, path
        seen.add(key)
        ops = insn.operands
        if insn.id == cx.X86_INS_CALL:
            out = {"exit": "call", "at": va, "text": "%s %s" % (insn.mnemonic, insn.op_str)}
            if ops[0].type == cx.X86_OP_IMM:
                out["target"] = ops[0].imm
            elif ops[0].type == cx.X86_OP_MEM and ops[0].mem.base == cx.X86_REG_RIP and ops[0].mem.index == 0:
                slot = va + insn.size + ops[0].mem.disp
                out["slot"] = slot
                out["target"] = relative.get(slot)
            return out, path
        if insn.id == cx.X86_INS_RET:
            return {"exit": "ret", "at": va}, path
        if insn.id == cx.X86_INS_JMP:
            if ops[0].type != cx.X86_OP_IMM:
                return {"exit": "indirect", "at": va}, path
            va = ops[0].imm
            continue
        if insn.id in JCC:
            if flags is None:
                return {"exit": "branch", "at": va, "text": "%s %s" % (insn.mnemonic, insn.op_str)}, path
            taken = JCC[insn.id](*flags)
            path.append([va, "%s; %s" % (setter, insn.mnemonic), taken])
            va = ops[0].imm if taken else va + insn.size
            continue
        if insn.group(capstone.CS_GRP_JUMP):
            return {"exit": "branch", "at": va, "text": "%s %s" % (insn.mnemonic, insn.op_str)}, path
        if insn.id in (cx.X86_INS_CMP, cx.X86_INS_TEST):
            a, b = value(insn, ops[0]), value(insn, ops[1])
            flags = None if a is None or b is None else flag_bits(insn.id, a, b, ops[0].size)
            setter = "%s %s" % (insn.mnemonic, insn.op_str)
            va += insn.size
            continue
        if insn.id == cx.X86_INS_MOV and ops[0].type == cx.X86_OP_REG and ops[1].type == cx.X86_OP_MEM:
            name = insn.reg_name(ops[0].reg)
            v = value(insn, ops[1]) if ops[0].size in (4, 8) else None
            regs.pop(PARENT[name], None)
            if v is not None:
                regs[PARENT[name]] = v
            va += insn.size
            continue
        for name in writes(insn):
            if name in FLAGS:
                flags = None
            elif PARENT.get(name) == "rsp":
                return {"exit": "rsp", "at": va}, path
            elif name in PARENT:
                regs.pop(PARENT[name], None)
        for op in ops:
            if op.type == cx.X86_OP_MEM and op.access & capstone.CS_AC_WRITE:
                if mem_rsp(op):
                    for k in [k for k in mem if k < op.mem.disp + op.size and op.mem.disp < k + 8]:
                        del mem[k]
        va += insn.size
    return {"exit": "budget", "at": va}, path


def site_record(img, rows, call, fde):
    buf, how = buffer_offset(rows, predecessors(rows), call)
    insn = rows[call]
    ret = call + insn.size
    out = {"call": call, "read": READS[insn.operands[0].imm], "fde": fde, "buffer": buf, "binding": how,
           "known": call in KNOWN, "inputs": {}, "probes": {}}
    for group, table in (("inputs", INPUTS), ("probes", PROBES)):
        for name, words in table.items():
            exit_, path = evaluate(rows, ret, buf, words, img.relative())
            out[group][name] = {"path": path, **exit_}
    return out


def derive(img, blob, lo=None, hi=None):
    text = img.named[".text"]
    lo = text["address"] if lo is None else lo
    hi = text["address"] + text["size"] if hi is None else hi
    hits, cache = census(img, blob, lo, hi)
    calls = []
    others = []
    for rec in hits:
        if rec["kind"] == "call":
            rows = cache[tuple(rec["fde"])]
            calls.append(site_record(img, rows, rec["insn"], rec["fde"]))
        else:
            others.append(rec)
    return {"calls": calls, "other_fields": others}


def hexify(obj):
    if isinstance(obj, dict):
        return {k: v if k == "unresolved_entries" else hexify(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [hexify(v) for v in obj]
    if isinstance(obj, int) and not isinstance(obj, bool) and obj > 9:
        return "%#x" % obj
    return obj


# The absent/found split of 0x2a4c609 and 0x2a4c725 is a branchless select on a copy of the tag: bit 0 picks
# the account's code hash (copy + 0x28) or the 32-byte constant 0x4585a0, which is then passed to 0x3d48830.
FACTS = [
    (0x2A4C77A, "movups xmm0, xmmword ptr [rsp + 0x10]"), (0x2A4C790, "movaps xmmword ptr [rsp + 0x90], xmm0"),
    (0x2A4C7C1, "mov rcx, qword ptr [rsp + 0x90]"), (0x2A4C7C9, "lea rdx, [rsp + 0xb8]"),
    (0x2A4C7D1, "lea rax, [rip - 0x25f4238]"), (0x2A4C7D8, "test cl, 1"), (0x2A4C7DB, "cmovne rax, rdx"),
    (0x2A4C7E1, "movups xmm0, xmmword ptr [rsp + 0x10]"), (0x2A4C7F7, "movaps xmmword ptr [rsp + 0x90], xmm0"),
    (0x2A4C828, "mov rcx, qword ptr [rsp + 0x90]"), (0x2A4C830, "lea rdx, [rsp + 0xb8]"),
    (0x2A4C838, "lea rax, [rip - 0x25f429f]"), (0x2A4C83F, "test cl, 1"), (0x2A4C842, "cmovne rax, rdx"),
    (0x2A4C85A, "movupd xmm0, xmmword ptr [rax]"), (0x2A4C879, "lea rdi, [rsp + 0x10]"), (0x2A4C87E, "lea r14, [rsp + 0x70]"),
    (0x2A4C886, "mov rdx, r14"), (0x2A4C889, "call 0x3d48830"),
]
EMPTY_CODE = (0x4585A0, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
# absent/found split per call, re-derived from the records (first differing test of the two paths)
FAMILIES = {
    "test al, 1; je": ["0x29a7120", "0x2a47887", "0x2a47991", "0x4211d77", "0x433c105", "0x43440c9", "0x434d0ba",
                       "0x434d219", "0x43c8a5e", "0x56024da", "0x560656a"],
    "cmp eax, 1; jne": ["0x2a3e567", "0x2a3e699", "0x432395e", "0x434d30a", "0x434d958", "0x43c8fa8"],
    "test rax, rax; je": ["0x433bfd7", "0x433c075", "0x434d027", "0x434d192", "0x43c89d4"],
    "test rax, rax; je (before the error test)": ["0x3c27a69", "0x3c27bd6", "0x3c28829", "0x3c28dc1"],
    "none (branchless bit-0 select, FACTS)": ["0x2a4c609", "0x2a4c725"],
}
DEALLOC = ("0x64df4a0", "0x635de30")


def facts(img, blob):
    bad = []
    for va, text in FACTS:
        insn = next(CS.disasm(bytes(blob[img.offset(va):img.offset(va) + 16]), va), None)
        if insn is None or "%s %s" % (insn.mnemonic, insn.op_str) != text:
            bad.append(va)
    if bytes(blob[img.offset(EMPTY_CODE[0]):img.offset(EMPTY_CODE[0]) + 32]).hex() != EMPTY_CODE[1]:
        bad.append(EMPTY_CODE[0])
    return bad


def families(calls):
    out = {}
    for rec in calls:
        absent, found = rec["inputs"]["absent"]["path"], rec["inputs"]["found"]["path"]
        index = next((i for i, (a, f) in enumerate(zip(absent, found)) if a != f), None)
        if index is None:
            name = "none (branchless bit-0 select, FACTS)"
        else:
            name = absent[index][1] + (" (before the error test)" if index == 0 else "")
        out.setdefault(name, []).append(rec["call"])
    return out


def agreement(calls):
    """On the reads' domain (tags 0, 1, 2; sub-tags 3, 4) every call separates the three results the same way."""
    for rec in calls:
        ins = rec["inputs"]
        name = rec["call"]
        err = {k: ins[k] for k in ("error3", "error4", "error3-empty", "error4-empty")}
        for k in ("error3", "error4"):
            require(ins[k]["exit"] == "call" and (ins[k].get("slot"), ins[k].get("target")) == DEALLOC,
                    "%s: %s does not free the message through %s" % (name, k, DEALLOC))
        for k in ("error3-empty", "error4-empty"):
            require(ins[k].get("target") != DEALLOC[1], "%s: %s frees an empty message" % (name, k))
        boxed = rec["probes"]["sub2"]
        require(boxed["exit"] == "call" and "target" not in boxed, "%s: sub-tag 2 arm is not an indirect call" % name)
        reachable = [(json.dumps(r["path"]), r["exit"], r["at"]) for r in ins.values()]
        require((json.dumps(boxed["path"]), boxed["exit"], boxed["at"]) not in reachable,
                "%s: a reachable result takes the sub-tag 2 arm" % name)
        # every pair of results the reads can return parts at a common tag test with opposite outcomes
        for e in err.values():
            for k in ("absent", "found"):
                require(parted(e["path"], ins[k]["path"]), "%s: an error and %s are not parted by a tag test" % (name, k))
        require(parted(ins["absent"]["path"], ins["found"]["path"]) or name in
                FAMILIES["none (branchless bit-0 select, FACTS)"], "%s: absent and found are not parted" % name)


def parted(p, q):
    for a, b in zip(p, q):
        if a[0] != b[0]:
            return False
        if a[2] != b[2]:
            return True
    return False


def subset(records, lo, hi):
    return {"calls": [c for c in records["calls"] if lo <= int(c["call"], 16) < hi],
            "other_fields": [f for f in records["other_fields"] if lo <= int(f["field"], 16) < hi]}


def controls(img, records):
    blob = bytearray(img.blob)
    count = 0
    for rec in records["calls"]:
        call = int(rec["call"], 16)
        lo, hi = (int(x, 16) for x in rec["fde"])
        first = int(rec["inputs"]["absent"]["path"][0][0], 16)
        size = rows_size(img, first)
        cc_at = first if size == 2 else first + 1
        patches = [("call opcode -> jmp", call, 0xE9),
                   ("rel32 low byte + 1", call + 1, (blob[img.offset(call + 1)] + 1) & 0xFF),
                   ("first jcc inverted", cc_at, blob[img.offset(cc_at)] ^ 1)]
        want = subset(records, lo, hi)
        for name, va, byte in patches:
            o = img.offset(va)
            old = blob[o]
            blob[o] = byte
            try:
                got = hexify(derive(img, blob, lo, hi))
                caught = got != want
            except Fail:
                caught = True
            finally:
                blob[o] = old
            require(caught, "control not caught: %s at %#x (call %s)" % (name, va, rec["call"]))
            count += 1
    for va, text in FACTS:
        o = img.offset(va)
        blob[o + 1] ^= 0x01
        caught = bool(facts(img, blob))
        blob[o + 1] ^= 0x01
        require(caught, "fact control not caught at %#x" % va)
        count += 1
    o = img.offset(EMPTY_CODE[0])
    blob[o] ^= 1
    require(bool(facts(img, blob)), "constant control not caught")
    blob[o] ^= 1
    return count + 1


def rows_size(img, va):
    return next(CS.disasm(bytes(img.blob[img.offset(va):img.offset(va) + 16]), va)).size


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    img = X.load_image()
    blob = img.blob
    result = derive(img, blob)
    result["relocations"] = relocation_refs(img)
    result["neighbour_branches"] = neighbour_branches(img, blob)
    text = hexify(result)
    if args.write:
        RECORDS.write_text(json.dumps(text, indent=1) + "\n")
    committed = json.loads(RECORDS.read_text())
    require(committed == text, "records.json differs from the derivation")
    calls = committed["calls"]
    require(len(calls) == 28 and {c["call"] for c in calls if c["known"]} == {"%#x" % k for k in KNOWN},
            "census: %d calls" % len(calls))
    require(not committed["relocations"] and not committed["neighbour_branches"], "non-call references")
    require([f["kind"] for f in committed["other_fields"]] == ["not a reference"], "other rel32 fields")
    require(not facts(img, blob), "instruction facts: %s" % facts(img, blob))
    fam = families(calls)
    require(fam == FAMILIES, "families differ: %s" % fam)
    agreement(calls)
    n = controls(img, committed)
    print("census: %d calls (%d new) of 0x3d48970/0x3d48700 in %d functions; other rel32 fields %d (none a "
          "reference); relocations 0; neighbour branches 0" % (
              len(calls), sum(not c["known"] for c in calls), len({c["fde"][0] for c in calls}),
              len(committed["other_fields"])))
    for name, sites in FAMILIES.items():
        print("split %-45s %2d: %s" % (name, len(sites), " ".join(sites)))
    print("agreement on tags 0, 1, 2 and sub-tags 3, 4: %d/%d calls; facts %d/%d; controls %d/%d caught" % (
        len(calls), len(calls), len(FACTS) + 1, len(FACTS) + 1, n, n))


if __name__ == "__main__":
    try:
        main()
    except Fail as exc:
        sys.exit("verify: FAIL: %s" % exc)
