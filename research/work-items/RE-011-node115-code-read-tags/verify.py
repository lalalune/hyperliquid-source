#!/usr/bin/env python3
"""Verify the RE-011 code-read packet (0x3d48830) against node #115.

Static checks on the pinned ELF (parsed and decoded with Capstone, never run):
FDE extents, relocations, the decoder's error-kind jump table, the format
template, the two halves of keccak256("") the preparations compare with,
instruction facts of the code read 0x3d48830, its decoder 0x3d484f0, the
adapter 0x43c8ec0, the preparations 0x433c5d0 / 0x433c700 and the reader
offsets of the three state reads, and a
scan of the read and the decoder: every store overlapping the result tag word
[rbx, rbx+8) is a listed one and rbx is written only by the listed prologue,
epilogue and landing-pad instructions. Census (shared with
RE-011-node115-state-read-callers/verify.py): every rel32 field of .text that
resolves to 0x3d48830, 0x43c8ec0, the decoder, or GOT slot 0x64e6458; the
relocations naming them; the branches of their neighbours. Sort: a small
evaluator runs every call site of 0x3d48830 from its return address with only
the result words given (tag, word +8) and stops at the first branch on any
other value. records.json holds the derivation. Every fact has a corruption
control; every call site has three code-byte controls.

Then emulate.py regenerates the executed vectors, which must equal the
committed file, and the instructions not executed must be exactly the landing
pads of the read and the decoder and the listed unreachable arms of the
adapter and the preparations.

    python3 verify.py [--write] [--binary-only]
"""
import argparse
import importlib.util
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86 as cx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

CENSUS = ROOT / "research/work-items/RE-011-node115-state-read-callers/verify.py"
RECORDS = HERE / "records.json"
CODE_READ, DECODER, ADAPTER, SLOT = 0x3D48830, 0x3D484F0, 0x43C8EC0, 0x64E6458
FDES = {0x3D48830: 0x3D48969, 0x3D484F0: 0x3D48679, 0x43C8EC0: 0x43C8F71, 0x433C5D0: 0x433C6F3,
        0x433C700: 0x433C823}
LEAVES = (0x3D47EC0, 0x3D9E820, 0x3D5E960, 0x3916520, 0x4303530, 0x3D57FC0, 0x3D39FD0, 0x635DE30, 0x5D35050,
          0x5D35010, 0x141E3A0, 0x5C3EE30)
RELOCATIONS = {0x64DF4A0: 0x635DE30, 0x64E61B0: 0x5D35050, 0x64E61B8: 0x5D35010, 0x64DF6E8: 0x141E3A0,
               0x64DF4C0: 0x1680CAB, 0x64E0A40: 0x5C3EE30, 0x64E6C78: 0x64FDFC0, SLOT: ADAPTER}
TABLE = (0x7BC9EC, (0x3D4860A, 0x3D4860A, 0x3D4862D, 0x3D4862D, 0x3D4862D, 0x3D48616, 0x3D48616))
TEMPLATE = (0x4304A5, "c0023a20c000")
# landing pads: every instruction from here to the FDE end
PADS = {0x3D48830: 0x3D48942, 0x3D484F0: 0x3D48644}
# not reachable from the read: tag-2 boxed drops, the old-code drop, ud2 after a count overflow, landing pads
UNREACHED = {
    0x43C8EC0: {0x43C8F44, 0x43C8F47, 0x43C8F4A, 0x43C8F4C, 0x43C8F53, 0x43C8F56, 0x43C8F58, 0x43C8F6F},
    0x433C5D0: {0x433C68B, 0x433C68E, 0x433C691, 0x433C6B7, 0x433C6BB, 0x433C6BD, 0x433C6C0, 0x433C6E6, 0x433C6E8,
                0x433C6EB, 0x433C6EE},
    0x433C700: {0x433C7BB, 0x433C7BE, 0x433C7C1, 0x433C7E7, 0x433C7EB, 0x433C7ED, 0x433C7F0, 0x433C816, 0x433C818,
                0x433C81B, 0x433C81E},
}
TAG_STORES = {0x3D48830: {0x3D488EC, 0x3D488FA, 0x3D48913, 0x3D48929}, 0x3D484F0: {0x3D48632}}
RBX_WRITES = {0x3D48830: {0x3D48839, 0x3D4893C, 0x3D48942, 0x3D48956},
              0x3D484F0: {0x3D48504, 0x3D4863C, 0x3D48644, 0x3D48660}}
INSNS = [
    # code read 0x3d48830
    (0x3D48839, "mov rbx, rdi", None, "result pointer"),
    (0x3D4883C, "mov r15, qword ptr [rsi + 0x18]", None, "reader object"),
    (0x3D48846, "call 0x3d47ec0", None, "key builder: receiver and hash pointer"),
    (0x3D48873, "call 0x3d9e820", None, "key view"),
    (0x3D4888E, "mov rsi, qword ptr [r15 + 0x40]", None, "backend handle"),
    (0x3D4889C, "call 0x3d5e960", None, "backend get"),
    (0x3D488A9, "neg rcx", None, "first word"),
    (0x3D488AC, "jno 0x3d488f5", None, "error unless the first word is i64::MIN"),
    (0x3D488AE, "cmp dword ptr [rsp + 0x38], 1", None, "present iff low dword 1"),
    (0x3D488C8, "call qword ptr [rip + 0x279d8e2]", 0x64E61B0, "value bytes"),
    (0x3D488D8, "call 0x3d484f0", None, "code decoder"),
    (0x3D488DD, "cmp dword ptr [rsp], 5", None, "decoder success iff low dword 5"),
    (0x3D488E8, "mov qword ptr [rbx + 8], rax", None, "decoded object"),
    (0x3D488EC, "mov qword ptr [rbx], 5", None, "found tag 5"),
    (0x3D488FA, "mov qword ptr [rbx], 3", None, "backend error tag 3"),
    (0x3D48901, "mov qword ptr [rbx + 8], rax", None, "backend message capacity"),
    (0x3D4890B, "mov qword ptr [rbx + 8], 0", None, "absent: null"),
    (0x3D48913, "mov qword ptr [rbx], 5", None, "absent tag 5"),
    (0x3D4891C, "movups xmm0, xmmword ptr [rsp]", None, "decoder result copy"),
    (0x3D48929, "movups xmmword ptr [rbx], xmm0", None, "decoder tag word"),
    (0x3D4892F, "call qword ptr [rip + 0x279d883]", 0x64E61B8, "release"),
    # code decoder 0x3d484f0
    (0x3D48504, "mov rbx, rdi", None, "result pointer"),
    (0x3D48536, "call 0x3916520", None, "codec"),
    (0x3D4853B, "cmp byte ptr [rsp + 0x60], 9", None, "codec success iff tag byte 9"),
    (0x3D48547, "mov qword ptr [rbx + 8], rax", None, "decoded object"),
    (0x3D4854B, "mov eax, 5", None, "tag 5"),
    (0x3D4857D, "call 0x4303530", None, "hex of the value bytes"),
    (0x3D4858A, "mov rax, qword ptr [rip + 0x27984af]", 0x64E0A40, "error Display"),
    (0x3D485A7, "lea rsi, [rip - 0x3918109]", 0x4304A5, "template"),
    (0x3D485BB, "call qword ptr [rip + 0x2797127]", 0x64DF6E8, "format"),
    (0x3D485EC, "movups xmmword ptr [rbx + 8], xmm0", None, "message"),
    (0x3D485F0, "movzx eax, byte ptr [rsp]", None, "error kind: the codec tag byte"),
    (0x3D485FA, "lea rcx, [rip - 0x358bc15]", 0x7BC9EC, "error-kind jump table"),
    (0x3D4862D, "mov eax, 4", None, "tag 4"),
    (0x3D48632, "mov qword ptr [rbx], rax", None, "tag 5 or 4"),
    # adapter 0x43c8ec0 (GOT 0x64e6458) and the reader offsets of the three reads
    (0x43C8EC5, "lea rax, [rdi + 0x928]", None, "adapter: code reader"),
    (0x43C8EE8, "call 0x3d48830", None, "adapter: code read"),
    (0x43C8EF1, "cmp rax, 5", None, "adapter: success tag, full word"),
    (0x43C8EFC, "test rax, rax", None, "adapter: null code"),
    (0x43C8F27, "mov rbx, qword ptr [rip + 0x211dd4a]", 0x64E6C78, "adapter: default code static"),
    (0x43C8F38, "lock inc qword ptr [rax]", None, "adapter: new reference"),
    (0x43C8F61, "call 0x435059c", None, "adapter: static initializer"),
    (0x43C8F8B, "add rsi, 0x20", None, "basic: account reader"),
    (0x43C89BA, "add rsi, 0x20", None, "fold: account reader"),
    (0x43C8A26, "add r14, 0x1230", None, "fold: storage reader"),
    # twin code-object preparations: code field +0x70, code hash +0x48..+0x68
    (0x433C5D7, "cmp qword ptr [rdi + 0x70], 0", None, "prep: code present"),
    (0x433C5FF, "pcmpeqb xmm1, xmmword ptr [rip - 0x3eea5e7]", 0x452020, "prep: hash bytes 16..32"),
    (0x433C607, "pcmpeqb xmm0, xmmword ptr [rip - 0x3ee8e1f]", 0x4537F0, "prep: hash bytes 0..16"),
    (0x433C60F, "pand xmm0, xmm1", None, "prep: both halves must match"),
    (0x433C613, "pmovmskb eax, xmm0", None, "prep: one mask bit per byte of the combined compare"),
    (0x433C617, "cmp eax, 0xffff", None, "prep: hash is keccak256 of nothing"),
    (0x433C637, "mov eax, 0x928", None, "prep: code reader"),
    (0x433C63C, "add rax, qword ptr [rsi]", None, "prep: state database"),
    (0x433C64A, "call 0x3d48830", None, "prep: code read"),
    (0x433C693, "mov r14, qword ptr [rip + 0x21aa5de]", 0x64E6C78, "prep: default code static"),
    (0x433C6AB, "add rbx, 0x70", None, "prep: code field"),
    (0x433C6C6, "mov qword ptr [rbx], r14", None, "prep: code field store"),
    (0x433C707, "cmp qword ptr [rdi + 0x70], 0", None, "prep twin: code present"),
    (0x433C72F, "pcmpeqb xmm1, xmmword ptr [rip - 0x3eea717]", 0x452020, "prep twin: hash bytes 16..32"),
    (0x433C737, "pcmpeqb xmm0, xmmword ptr [rip - 0x3ee8f4f]", 0x4537F0, "prep twin: hash bytes 0..16"),
    (0x433C73F, "pand xmm0, xmm1", None, "prep twin: both halves must match"),
    (0x433C743, "pmovmskb eax, xmm0", None, "prep twin: one mask bit per byte of the combined compare"),
    (0x433C747, "cmp eax, 0xffff", None, "prep twin: hash is keccak256 of nothing"),
    (0x433C767, "mov eax, 0x928", None, "prep twin: code reader"),
    (0x433C76C, "add rax, qword ptr [rsi]", None, "prep twin: state database"),
    (0x433C77A, "call 0x3d48830", None, "prep twin: code read"),
    (0x433C7C3, "mov r14, qword ptr [rip + 0x21aa4ae]", 0x64E6C78, "prep twin: default code static"),
    (0x433C7DB, "add rbx, 0x70", None, "prep twin: code field"),
    (0x433C7F6, "mov qword ptr [rbx], r14", None, "prep twin: code field store"),
]
# keccak256 of the empty input, compared by both preparations as two 16-byte halves
EMPTY_HASH = ((0x4537F0, 0x452020), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
SCAN_CONTROLS = [
    (0x3D48830, 0x3D48840, "4989e6", "488903", "extra tag store"),
    (0x3D484F0, 0x3D484FE, "4989d6", "488903", "extra tag store"),
    (0x3D48830, 0x3D48840, "4989e6", "4889c3", "extra write of rbx"),
    (0x3D48830, 0x3D48840, "4989e6", "0f1103", "extra vector store to the tag word"),
    (0x3D484F0, 0x3D484FE, "4989d6", "0f1103", "extra vector store to the tag word"),
]
RBX = (cx.X86_REG_RBX, cx.X86_REG_EBX, cx.X86_REG_BX, cx.X86_REG_BL, cx.X86_REG_BH)
# result words given to the evaluator at each call site: offset -> qword
INPUTS = {
    "found": {0: 5, 8: 0x7E0001000},
    "absent": {0: 5, 8: 0},
    "backend-error": {0: 3, 8: 0x20},
    "backend-error-empty": {0: 3, 8: 0},
    "decode-error": {0: 4, 8: 0x20},
    "decode-error-empty": {0: 4, 8: 0},
}
# words the read never writes (emulate.py): tags 0, 1, 2, 6 and words with high bits set
PROBES = {
    "tag0": {0: 0, 8: 0x20},
    "tag1": {0: 1, 8: 0x20},
    "tag2": {0: 2, 8: 0x7E0002000},
    "tag6": {0: 6, 8: 0x20},
    "tag2^32+5": {0: (1 << 32) + 5, 8: 0x7E0001000},
    "tag2^32+2": {0: (1 << 32) + 2, 8: 0x7E0002000},
}
DEALLOC = ("0x64df4a0", "0x635de30")
CALLERS = 7          # direct calls of 0x3d48830
SLOT_CALLERS = 7     # indirect calls through GOT 0x64e6458 (the adapter)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load(CENSUS, "re11_state_read_callers_verify")


def decoder(detail=True):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = detail
    return cs


def decode(blob, image, va):
    o = image.offset(va)
    row = next(decoder().disasm(bytes(blob[o:o + 16]), va, 1), None)
    require(row is not None, "decode %#x" % va)
    return row


def rip_target(row):
    for op in row.operands:
        if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RIP:
            return row.address + row.size + op.mem.disp
    return None


def check_insn(blob, image, va, text, target):
    row = decode(blob, image, va)
    require("%s %s" % (row.mnemonic, row.op_str) == text, "%#x is %r" % (va, text))
    require(rip_target(row) == target, "%#x names %s" % (va, target and hex(target)))
    return row.size


def rows(blob, image, start, end):
    out = list(decoder().disasm(bytes(blob[image.offset(start):image.offset(end)]), start))
    require(out and out[-1].address + out[-1].size == end, "%#x..%#x decodes to its end" % (start, end))
    return out


def stored(row, op):
    """Capstone 5.0.7 marks the memory destination of movups/movaps/... as read only, so the first
    operand of every mov-family instruction is taken as written too."""
    return bool(op.access & capstone.CS_AC_WRITE) or (row.mnemonic.startswith("mov") and op is row.operands[0])


def scan(blob, image, fn):
    """Stores overlapping the tag word and writes of rbx in the read or the decoder."""
    stores, writes = set(), set()
    for row in rows(blob, image, fn, FDES[fn]):
        for op in row.operands:
            if op.type == cx.X86_OP_REG and op.reg in RBX and op.access & capstone.CS_AC_WRITE:
                writes.add(row.address)
            elif op.type == cx.X86_OP_MEM and op.mem.base in RBX and row.mnemonic != "lea" and \
                    stored(row, op) and op.mem.disp < 8 and op.mem.disp + op.size > 0:
                stores.add(row.address)
    require(stores == TAG_STORES[fn], "%#x tag-word stores %s" % (fn, sorted(map(hex, stores))))
    require(writes == RBX_WRITES[fn], "%#x writes of rbx %s" % (fn, sorted(map(hex, writes))))


def check_table(blob, image):
    table, targets = TABLE
    raw = struct.unpack_from("<7i", blob, image.offset(table))
    require(tuple(table + v for v in raw) == targets, "jump table %#x" % table)


def check_template(blob, image):
    va, text = TEMPLATE
    require(bytes(blob[image.offset(va):image.offset(va) + 6]).hex() == text, "format template at %#x" % va)


def check_empty_hash(blob, image):
    (low, high), text = EMPTY_HASH
    halves = bytes(blob[image.offset(low):image.offset(low) + 16]) + bytes(blob[image.offset(high):image.offset(high) + 16])
    require(halves.hex() == text, "empty-code hash halves at %#x, %#x" % (low, high))


def check_binary(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x..%#x" % (start, end))
    for va in LEAVES:
        require(image.exact_fde(va)[0] == va, "leaf FDE %#x" % va)
    rel = image.relative()
    for slot, target in RELOCATIONS.items():
        require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
    blob = image.blob
    sizes = {va: check_insn(blob, image, va, text, target) for va, text, target, _ in INSNS}
    check_table(blob, image)
    check_template(blob, image)
    check_empty_hash(blob, image)
    for fn in TAG_STORES:
        scan(blob, image, fn)
    rejected = 0
    for va, text, target, label in INSNS:
        copy = bytearray(blob)
        copy[image.offset(va) + sizes[va] - 1] ^= 0x01
        try:
            check_insn(copy, image, va, text, target)
        except (ValueError, StopIteration):
            rejected += 1
            continue
        raise ValueError("corruption accepted: " + label)
    for k in range(7):
        copy = bytearray(blob)
        copy[image.offset(TABLE[0]) + 4 * k] ^= 0x04
        try:
            check_table(copy, image)
        except ValueError:
            rejected += 1
            continue
        raise ValueError("jump-table corruption accepted: [%d]" % k)
    copy = bytearray(blob)
    copy[image.offset(TEMPLATE[0]) + 2] ^= 0x01
    try:
        check_template(copy, image)
        raise RuntimeError("template corruption accepted")
    except ValueError:
        rejected += 1
    for va in EMPTY_HASH[0]:
        copy = bytearray(blob)
        copy[image.offset(va) + 15] ^= 0x01
        try:
            check_empty_hash(copy, image)
            raise RuntimeError("empty-hash corruption accepted at %#x" % va)
        except ValueError:
            rejected += 1
    for fn, va, old, new, label in SCAN_CONTROLS:
        copy = bytearray(blob)
        o = image.offset(va)
        require(bytes(copy[o:o + 3]).hex() == old, "scan control anchor %#x" % va)
        copy[o:o + 3] = bytes.fromhex(new)
        try:
            scan(copy, image, fn)
        except ValueError:
            rejected += 1
            continue
        raise ValueError("scan accepted %s at %#x" % (label, va))
    return {"fdes": len(FDES), "leaf_fdes": len(LEAVES), "relocations": len(RELOCATIONS),
            "instructions": len(INSNS), "table_entries": 7, "constants": 2, "scanned": len(TAG_STORES),
            "corruptions_rejected": rejected}


# census and sort --------------------------------------------------------------
def census_of(image, blob, target, lo=None, hi=None):
    text = image.named[".text"]
    lo = text["address"] if lo is None else lo
    hi = text["address"] + text["size"] if hi is None else hi
    C.READS.clear()
    C.READS[target] = "%#x" % target
    hits, cache = C.census(image, blob, lo, hi)
    return hits, cache


def derive(image, blob, lo=None, hi=None):
    C.KNOWN, C.INPUTS, C.PROBES = set(), INPUTS, PROBES
    hits, cache = census_of(image, blob, CODE_READ, lo, hi)
    calls, others = [], []
    for rec in hits:
        if rec["kind"] == "call":
            site = C.site_record(image, cache[tuple(rec["fde"])], rec["insn"], rec["fde"])
            for key in ("read", "known"):
                site.pop(key)
            calls.append(site)
        else:
            others.append(rec)
    out = {"calls": calls, "other_fields": others}
    if lo is None:
        out["relocations"] = C.relocation_refs(image)
        out["neighbour_branches"] = C.neighbour_branches(image, blob)
        slot_hits, _ = census_of(image, blob, SLOT)
        out["slot_references"] = slot_hits
        adapter_hits, _ = census_of(image, blob, ADAPTER)
        out["adapter_rel32"] = adapter_hits
        out["adapter_relocations"] = C.relocation_refs(image)
        decoder_hits, _ = census_of(image, blob, DECODER)
        out["decoder_rel32"] = decoder_hits
    return C.hexify(out)


def site_rules(rec):
    """The decision structure every call site must have, read from its evaluated paths."""
    ins, probes, name = rec["inputs"], rec["probes"], rec["call"]
    first = {k: r["path"][0] for k, r in {**ins, **probes}.items()}
    require(len({(p[0], p[1]) for p in first.values()}) == 1 and next(iter(first.values()))[1] == "cmp rax, 5; jne",
            "%s: the first test is not one full-word compare with 5" % name)
    for k in ("found", "absent"):
        require(not ins[k]["path"][0][2], "%s: %s leaves the success arm" % (name, k))
    for k in ("backend-error", "backend-error-empty", "decode-error", "decode-error-empty"):
        require(ins[k]["path"][0][2], "%s: %s takes the success arm" % (name, k))
    split = (ins["found"]["path"][1], ins["absent"]["path"][1])
    require(split[0][0] == split[1][0] and split[0][1].startswith("test ") and split[0][2] != split[1][2],
            "%s: found and absent do not part at one test of word +8" % name)
    for k in ("backend-error", "decode-error"):
        require(ins[k]["exit"] == "call" and (ins[k].get("slot"), ins[k].get("target")) == DEALLOC,
                "%s: %s does not free the message through %s" % (name, k, DEALLOC))
    for k in ("backend-error-empty", "decode-error-empty"):
        require(ins[k].get("target") != DEALLOC[1], "%s: %s frees an empty message" % (name, k))
    boxed = probes["tag2"]
    require(decisions(boxed)[-1] == "boxed drop", "%s: tag 2 arm is not an indirect call" % name)
    reachable = [(json.dumps(r["path"]), r["exit"], r["at"]) for r in ins.values()]
    require((json.dumps(boxed["path"]), boxed["exit"], boxed["at"]) not in reachable,
            "%s: a result of the read takes the tag 2 arm" % name)
    for k in ("tag0", "tag1"):
        require(probes[k]["path"][1][1:] == ["cmp eax, 2; jb", True] and probes[k].get("target") != DEALLOC[1],
                "%s: %s is not passed over without a drop" % (name, k))
    return {k: decisions(r) for k, r in {**ins, **probes}.items()}


def decisions(result):
    """One evaluated path as named predicates (register names and je/jne polarity removed) and its outcome."""
    out = []
    for _, text, taken in result["path"]:
        test, jump = text.split("; ")
        if test == "cmp rax, 5" and jump == "jne":
            out.append(("tag == 5", not taken))
        elif test.startswith("test ") and test.split(" ", 1)[1] not in ("rsi, rsi",) and jump in ("je", "jne"):
            out.append(("word8 == 0", taken if jump == "je" else not taken))
        elif test == "cmp eax, 2" and jump == "jb":
            out.append(("low dword < 2", taken))
        elif test == "cmp eax, 2" and jump == "je":
            out.append(("low dword == 2", taken))
        elif test == "test rsi, rsi" and jump == "je":
            out.append(("capacity == 0", taken))
        else:
            raise ValueError("unexpected test %r" % text)
    if result["exit"] == "call" and (result.get("slot"), result.get("target")) == DEALLOC:
        outcome = "free message"
    elif result["exit"] == "call" and "target" not in result and "slot" not in result and \
            out and out[-1] == ("low dword == 2", True):
        outcome = "boxed drop"
    else:
        # the evaluator stopped in the caller's continuation (an unrelated test, call or return)
        outcome = "no drop"
    return out + [outcome]


def check_records(image, write):
    derived = derive(image, image.blob)
    if write:
        RECORDS.write_text(json.dumps(derived, indent=1) + "\n")
    committed = json.loads(RECORDS.read_text())
    require(committed == derived, "records.json differs from the derivation")
    calls = committed["calls"]
    require(len(calls) == CALLERS, "census: %d calls of 0x3d48830" % len(calls))
    require(not committed["other_fields"] and not committed["relocations"] and not committed["neighbour_branches"],
            "0x3d48830 has a reference other than a direct call")
    slots = committed["slot_references"]
    require(len(slots) == SLOT_CALLERS and all(s["kind"] == "rip-relative" and s["text"].startswith("call qword ptr")
                                              for s in slots), "GOT 0x64e6458: %d indirect calls" % len(slots))
    require(not committed["adapter_rel32"], "0x43c8ec0 is referenced by a rel32 field")
    require(committed["adapter_relocations"] == [[".rela.dyn", "%#x" % SLOT, 8, "%#x" % ADAPTER]],
            "0x43c8ec0 is named by exactly one RELATIVE relocation, at GOT 0x64e6458")
    shapes = {json.dumps(site_rules(rec)) for rec in calls}
    require(len(shapes) == 1, "call sites differ in their decision structure: %d shapes" % len(shapes))
    return committed, json.loads(shapes.pop())


def check_controls(image, committed):
    """Per call: call -> jmp, rel32 low byte + 1, first conditional jump inverted; each must change the derivation
    of its function or fail it."""
    blob = bytearray(image.blob)
    count = 0
    for rec in committed["calls"]:
        call = int(rec["call"], 16)
        lo, hi = (int(x, 16) for x in rec["fde"])
        first = int(rec["inputs"]["found"]["path"][0][0], 16)
        size = next(decoder(False).disasm(bytes(blob[image.offset(first):image.offset(first) + 16]), first)).size
        cc_at = first if size == 2 else first + 1
        want = {"calls": [c for c in committed["calls"] if lo <= int(c["call"], 16) < hi], "other_fields": []}
        for label, va, byte in (("call opcode -> jmp", call, 0xE9),
                                ("rel32 low byte + 1", call + 1, (blob[image.offset(call + 1)] + 1) & 0xFF),
                                ("first jcc inverted", cc_at, blob[image.offset(cc_at)] ^ 1)):
            o = image.offset(va)
            old = blob[o]
            blob[o] = byte
            try:
                got = derive(image, blob, lo, hi)
                caught = got != want
                if not caught:
                    for c in got["calls"]:
                        site_rules(c)
            except (ValueError, C.Fail):
                caught = True
            finally:
                blob[o] = old
            require(caught, "control not caught: %s at %#x (call %s)" % (label, va, rec["call"]))
            count += 1
    return count


def check_emulation(image):
    emulate = load(HERE / "emulate.py", "re11_code_read_tags_emulate")
    texts, stats = emulate.build(image=image)
    for name, text in texts.items():
        require((emulate.TESTS / name).read_text() == text, name + " equals the regenerated emulation")
    env = emulate.Env(image)
    emulate.run_all(env)
    seen = env.m.seen
    executed = {}
    for fn, end in FDES.items():
        addresses = {r.address for r in rows(image.blob, image, fn, end)}
        missing = addresses - seen
        if fn in PADS:
            require(missing == {a for a in addresses if a >= PADS[fn]}, "%#x: only the landing pads are unexecuted" % fn)
        else:
            require(missing == UNREACHED[fn], "%#x: only the listed arms are unexecuted" % fn)
        executed["%#x" % fn] = "%d/%d" % (len(addresses) - len(missing), len(addresses))
    stats["executed"] = executed
    stats.pop("coverage", None)
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="rewrite records.json")
    parser.add_argument("--binary-only", action="store_true")
    args = parser.parse_args()
    image = X.load_image()
    result = {"sha256": X.SHA256, "binary": check_binary(image)}
    committed, shape = check_records(image, args.write)
    result["census"] = {"calls": len(committed["calls"]), "functions": len({c["fde"][0] for c in committed["calls"]}),
                        "slot_calls": len(committed["slot_references"]),
                        "decoder_callers": [h["insn"] for h in committed["decoder_rel32"] if h["kind"] == "call"]}
    result["decision_structure"] = shape
    result["call_controls_caught"] = check_controls(image, committed)
    if not args.binary_only:
        result["emulation"] = check_emulation(image)
    for key, value in result.items():
        print(key, value)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, C.Fail) as error:
        print("verify: " + str(error), file=sys.stderr)
        sys.exit(1)
