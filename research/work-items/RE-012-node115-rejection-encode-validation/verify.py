#!/usr/bin/env python3
"""RE-012 #3911: independent validation of db8a8607b9, the 383-byte #115 rejection encoder.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only: the binary is read, never
executed. Subject: research/work-items/RE-012-node115-transport-rejection-encode (rebuilt.hex, records.json),
pinned below by SHA-256. Nothing is imported from the subject packet or its replay helpers.

Part A recomputes the byte comparison of rebuilt.hex with #115 0x58619b0..0x5861b2f under the 18 four-byte
relocation fields of records.json, and resolves every field from the #115 instruction that holds it (rel32 or
RIP displacement, GOT slot through .rela.dyn RELATIVE). It checks the relocation kind against the instruction
form, that fields naming one symbol resolve to one #115 address and different symbols to different addresses,
and an identity fact for every resolved #115 target, read from #115 bytes only.

Part B interprets 0x58619b0 with tools/x86_115.py for every encoder result tag (0..7 EncodeError, 8 Ok) in
mode 0, the only mode its one caller passes, and in mode 1 with the argument-cache Once complete and not.
Stubs: the clock 0x5c842e0, the call at 0x58619e0 (0x4e49fc0, writes the 32-byte Result), sub_timespec
0x5c84210, drop_in_place<io::Error> 0x57e1970 and the slots of sdallocx, Once::call and panic_in_cleanup.

Part C: byte patches of the encoder, jump-table entry patches and corruptions of the subject's records change
rows or are rejected.

Default mode re-derives comparison.tsv, facts.tsv, vectors.tsv and controls.tsv and fails on any difference;
--write regenerates them.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SUBJECT = ROOT / "research/work-items/RE-012-node115-transport-rejection-encode"
SUBJECT_SHA256 = {  # the inputs this packet validates, as committed in db8a8607b9
    "rebuilt.hex": "d704c1c74bf574de4888e4f1387d3e6fec82067c1cd91e3faab028b6ad9e66c2",
    "records.json": "701fcc730100c1ea44c04565c8e36f35fad3a88ed1317b47896d09c2af970c4a",
}
START, END = 0x58619B0, 0x5861B2F
CALLER_FDE = (0x5A645E0, 0x5A64A92)
CALL_SITE = 0x5A646B2
TABLE, TAGS = 0x935DC0, 8
NOW, HELPER, SUB, DROP_IO = 0x5C842E0, 0x4E49FC0, 0x5C84210, 0x57E1970
SDALLOCX_SLOT, ONCE_SLOT, PANIC_SLOT = 0x64DF4A0, 0x64DF9F0, 0x64DF4C0
CELL, ONCE_WORD = 0x64F01C0, 0x64F01D8
CLOSURE_VTABLE, ONCE_LOCATION = 0x63FE250, 0x63FE278
ENCODE_ERROR_DROP = 0x57E1E70
R_PC32, R_PLT32, R_GOTPCREL, R_GOTPCRELX, R_REX_GOTPCRELX = 2, 4, 9, 41, 42

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def text(insn):
    s = ("%s %s" % (insn.mnemonic, insn.op_str)).strip()
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            s += " => %#x" % (insn.address + insn.size + op.mem.disp)
    return s


def body(img, lo, hi, patches=None):
    data = bytearray(img.blob[img.offset(lo):img.offset(hi)])
    for va, byte in (patches or {}).items():
        if lo <= va < hi:
            data[va - lo] = byte
    insns = {i.address: i for i in CS.disasm(bytes(data), lo)}
    require(sum(i.size for i in insns.values()) == hi - lo, "gap-free decode of %#x" % lo)
    return insns


class Dyn:
    """.dynsym names of the GLOB_DAT and JUMP_SLOT slots, and the RELATIVE map."""

    def __init__(self, img):
        blob, named = img.blob, img.named
        sym, strs = named[".dynsym"], named[".dynstr"]

        def name(index):
            at = strs["offset"] + struct.unpack_from("<I", blob, sym["offset"] + 24 * index)[0]
            return bytes(blob[at:blob.index(b"\0", at)]).decode()

        self.named_slots = {}
        for section in (".rela.dyn", ".rela.plt"):
            rela = named[section]
            for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
                slot, info, _ = struct.unpack_from("<QQq", blob, at)
                if info & 0xFFFFFFFF in (6, 7) and info >> 32:
                    self.named_slots[slot] = (info & 0xFFFFFFFF, name(info >> 32))
        self.relative = img.relative()


def section_of(img, va):
    for s in img.sections:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            return s["name"]
    return "-"


# ---------------------------------------------------------------------------------------------
# Part A: byte comparison and field resolution.

def compare(source, target, relocations):
    """Raw and masked equality; every differing byte must fall inside a four-byte relocation field."""
    require(len(source) == len(target) == END - START, "383-byte extent")
    fields = sorted(r["offset"] for r in relocations)
    require(all(b - a >= 4 for a, b in zip(fields, fields[1:])) and fields[0] >= 0 and fields[-1] + 4 <= len(target),
            "fields disjoint and inside the body")
    masked = {off + k for off in fields for k in range(4)}
    differing = [i for i in range(len(target)) if source[i] != target[i]]
    outside = [i for i in differing if i not in masked]
    zero_fields = sum(source[off:off + 4] == bytes(4) for off in fields)
    return {
        "bytes": len(target),
        "raw_equal": sum(a == b for a, b in zip(source, target)),
        "fields": len(fields),
        "masked_bytes": len(masked),
        "non_relocation_bytes": len(target) - len(masked),
        "non_relocation_equal": sum(source[i] == target[i] for i in range(len(target)) if i not in masked),
        "differing": len(differing),
        "differing_outside_fields": outside,
        "masked_equal_by_value": len(masked) - len(set(differing) & masked),
        "source_fields_zero": zero_fields,
    }


def resolve(img, dyn, relocations, target_patches=None):
    """Decode the #115 instruction holding each field and solve S from S + A - P (or the GOT slot)."""
    insns = body(img, START, END, target_patches)
    by_end = {i.address + i.size: i for i in insns.values()}
    rows, symbol_at = [], {}
    for r in relocations:
        va = START + r["offset"]
        insn = by_end.get(va + 4)
        require(insn is not None, "field %d is not the last four bytes of an instruction" % r["offset"])
        disp = struct.unpack_from("<i", bytes(insn.bytes), insn.size - 4)[0]
        effective = (va + 4 + disp) & ((1 << 64) - 1)
        op = insn.operands[-1] if insn.mnemonic != "call" else insn.operands[0]
        if insn.mnemonic == "call" and op.type == capstone.x86.X86_OP_IMM:
            form, ok = "call rel32", r["kind"] == R_PLT32
            resolved = effective - (r["addend"] + 4)
        elif insn.mnemonic == "call" and op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            form, ok = "call [rip+slot]", r["kind"] in (R_GOTPCREL, R_GOTPCRELX, R_REX_GOTPCRELX) and r["addend"] == -4
            require(section_of(img, effective) == ".got", "GOT slot %#x in .got" % effective)
            resolved = dyn.relative.get(effective)
            require(resolved is not None, "slot %#x has a RELATIVE value" % effective)
        elif insn.mnemonic in ("lea", "mov") and op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            form, ok = insn.mnemonic + " [rip+disp]", r["kind"] == R_PC32
            resolved = effective - (r["addend"] + 4)
        else:
            form, ok = "unexpected " + insn.mnemonic, False
        require(ok, "relocation kind %d does not fit %s at %#x" % (r["kind"], form, insn.address))
        key = r["symbol"] if r["symbol"] != "anon" else "anon@%d" % r["offset"]
        symbol_at.setdefault(key, set()).add(resolved)
        rows.append((r, insn, form, effective, resolved))
    named = {k: v for k, v in symbol_at.items()}
    require(all(len(v) == 1 for v in named.values()), "one #115 address per symbol: %r" % {
        k: sorted(map(hex, v)) for k, v in named.items() if len(v) > 1})
    addresses = [next(iter(v)) for v in named.values()]
    require(len(set(addresses)) == len(addresses), "different symbols resolve to different #115 addresses")
    return rows, {k: next(iter(v)) for k, v in named.items()}


def fde_start(img, va):
    require(img.exact_fde(va)[0] == va, "FDE start %#x" % va)
    return img.exact_fde(va)


def first_texts(img, va, count):
    lo, hi = img.exact_fde(va)
    out = []
    for insn in CS.disasm(bytes(img.blob[img.offset(lo):img.offset(hi)]), lo):
        out.append(text(insn))
        if len(out) == count:
            break
    return out


def identity(img, dyn, symbol, address):
    """One identity fact per resolved #115 target, from #115 bytes only. Returns the evidence text."""
    blob, rel = img.blob, dyn.relative
    if symbol == "_Unwind_Resume":
        require(section_of(img, address) == ".plt", "PLT stub")
        stub = next(CS.disasm(bytes(blob[img.offset(address):img.offset(address) + 16]), address))
        slot = stub.address + stub.size + stub.operands[0].mem.disp
        require(stub.mnemonic == "jmp" and dyn.named_slots.get(slot) == (7, "_Unwind_Resume"), "_Unwind_Resume PLT")
        return ".plt stub jmp [%#x], R_X86_64_JUMP_SLOT _Unwind_Resume" % slot
    if symbol.endswith("Timespec3now"):
        lo, hi = fde_start(img, address)
        calls = [i for i in CS.disasm(bytes(blob[img.offset(lo):img.offset(hi)]), lo) if i.mnemonic == "call"]
        first = calls[0]
        slot = first.address + first.size + first.operands[0].mem.disp
        require(dyn.named_slots.get(slot) == (6, "clock_gettime"), "first call is clock_gettime")
        require("cmp rdx, 0x3b9aca00" in first_texts(img, address, 12), "tv_nsec < 1e9 check")
        return "FDE %#x..%#x; first call through GLOB_DAT clock_gettime [%#x]; cmp rdx, 0x3b9aca00" % (lo, hi, slot)
    if symbol.endswith("Timespec12sub_timespec"):
        lo, hi = fde_start(img, address)
        texts = [text(i) for i in CS.disasm(bytes(blob[img.offset(lo):img.offset(hi)]), lo)]
        require("lea eax, [r8 + 0x3b9aca00]" in texts and "add eax, 0xc4653600" in texts, "nanosecond borrow")
        return "FDE %#x..%#x; borrow lea eax, [r8 + 0x3b9aca00] and carry add eax, 0xc4653600" % (lo, hi)
    if symbol.endswith("15encode_in_place"):
        lo, hi = fde_start(img, address)
        head = first_texts(img, address, 9)
        require(head[7:9] == ["mov r15, qword ptr [rsi]", "test edx, edx"], "reference slot and mode test")
        return "FDE %#x..%#x; one rel32 caller (census); mov r15, qword ptr [rsi]; test edx, edx" % (lo, hi)
    if symbol.endswith("10build_mode9ARGUMENTS"):
        require(section_of(img, address) == ".data", "argument cell in .data")
        state = struct.unpack_from("<I", blob, img.offset(address + 24))[0]
        require(state == 3, "Once state INCOMPLETE in the file image")
        return ".data cell; u32 at +24 (%#x) is 3 in the file image; passed as Once::call rdi" % (address + 24)
    if symbol.startswith(".rodata."):
        require(address == TABLE and section_of(img, address) == ".rodata", "jump table")
        entries = struct.unpack_from("<%di" % TAGS, blob, img.offset(TABLE))
        return ".rodata table, %d entries -> 0x58619b0+%s" % (TAGS, ",".join(str(TABLE + e - START) for e in entries))
    if symbol == "_rjem_sdallocx":
        lo, hi = fde_start(img, address)
        head = first_texts(img, address, 6)
        require(head[:5] == ["endbr64", "cmp rsi, 0x1000", "ja %#x" % (lo + 0xA0), "test edx, edx",
                             "jne %#x" % (lo + 0xA0)], "sized free fast path")
        drop = [text(i) for i in CS.disasm(bytes(blob[img.offset(ENCODE_ERROR_DROP):img.offset(ENCODE_ERROR_DROP + 67)]),
                                           ENCODE_ERROR_DROP) if i.mnemonic == "jmp" and "rip" in i.op_str]
        require(drop == ["jmp qword ptr [rip + 0xcfd60b] => %#x" % SDALLOCX_SLOT,
                         "jmp qword ptr [rip + 0xcfd5f6] => %#x" % SDALLOCX_SLOT], "destructor frees through the slot")
        return ("FDE %#x..%#x; endbr64; cmp rsi, 0x1000; test edx, edx (size and flags fast path); the 67-byte "
                "EncodeError destructor frees its String and 16-byte box through the same slot" % (lo, hi))
    if symbol.endswith("std..io..error..Error$GT$"):
        lo, hi = fde_start(img, address)
        head = first_texts(img, address, 24)
        require(head[5:7] == ["mov eax, edi", "and eax, 3"] and "mov r14, qword ptr [rdi - 1]" in head
                and "mov r12, qword ptr [rdi + 7]" in head, "io::Error repr tag test")
        return "FDE %#x..%#x; mov eax, edi; and eax, 3; custom box at [rdi - 1], vtable at [rdi + 7]" % (lo, hi)
    if symbol.endswith("4Once4call"):
        lo, hi = fde_start(img, address)
        insns = list(CS.disasm(bytes(blob[img.offset(lo):img.offset(hi)]), lo))
        texts = [text(i) for i in insns]
        futex = [t for t in texts if t == "mov edi, 0xca"]
        slots = sorted({i.address + i.size + op.mem.disp for i in insns for op in i.operands
                        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                        and dyn.named_slots.get(i.address + i.size + op.mem.disp) == (6, "syscall")})
        require(futex and slots, "futex(202) through the syscall slot")
        require("lock cmpxchg dword ptr [rbx], edx" in texts and "call qword ptr [rax + 0x20]" in texts,
                "state cmpxchg and FnMut::call_mut")
        return ("FDE %#x..%#x; lock cmpxchg dword ptr [rbx], edx on the u32 state; %d x mov edi, 0xca (SYS_futex) "
                "with GLOB_DAT syscall slot %s; call qword ptr [rax + 0x20] (call_mut of the closure vtable)" % (
                    lo, hi, len(futex), ",".join(map(hex, slots))))
    if symbol.endswith("bincode_fork..error..EncodeError$GT$"):
        lo, hi = fde_start(img, address)
        require(hi - lo == 67, "67-byte destructor")
        insns = list(CS.disasm(bytes(blob[img.offset(lo):img.offset(hi)]), lo))
        lea = insns[1]
        table = lea.address + lea.size + lea.operands[1].mem.disp
        entries = [table + e for e in struct.unpack_from("<8i", blob, img.offset(table))]
        arm = {}
        for tag, va in enumerate(entries):
            first = next(i for i in insns if i.address == va)
            arm[tag] = text(first) if first.mnemonic != "ret" else "ret"
        require([t for t, a in arm.items() if a != "ret"] == [3, 5, 7], "heap-owning variants 3, 5, 7")
        return "FDE %#x..%#x (67 B), table %#x: tag 3 %s; tag 5 %s; tag 7 %s; others ret" % (
            lo, hi, table, arm[3], arm[5], arm[7])
    if symbol.endswith("panic_in_cleanup"):
        lo, hi = fde_start(img, address)
        lea = [i for i in CS.disasm(bytes(blob[img.offset(lo):img.offset(hi)]), lo) if i.mnemonic == "lea"][0]
        at = lea.address + lea.size + lea.operands[1].mem.disp
        require(bytes(blob[img.offset(at):img.offset(at) + 36]) == b"panic in a destructor during cleanup",
                "panic string")
        return "FDE %#x..%#x; lea => %#x \"panic in a destructor during cleanup\" (36 B)" % (lo, hi, at)
    if symbol == "anon@284":
        words = struct.unpack_from("<3Q", blob, img.offset(address))
        require(section_of(img, address) == ".data.rel.ro" and words == (0, 8, 8)
                and address + 24 in rel and address + 32 in rel, "closure vtable")
        return ".data.rel.ro vtable {drop none, size 8, align 8, %#x, %#x}" % (rel[address + 24], rel[address + 32])
    if symbol == "anon@291":
        path, line, column = img.location(address, rel)
        require(path == "library/std/src/sync/once.rs", "Once Location")
        return ".data.rel.ro Location %s:%d:%d" % (path, line, column)
    raise Mismatch("no identity rule for %s" % symbol)


def comparison_rows(img, dyn, source, record):
    relocations = record["object"]["relocations"]
    metrics = compare(source, img.blob[img.offset(START):img.offset(END)], relocations)
    rows = ["metric\t%s\t%s" % (k, (",".join(map(str, v)) or "-") if isinstance(v, list) else v)
            for k, v in metrics.items()]
    fields, symbols = resolve(img, dyn, relocations)
    for r, insn, form, effective, resolved in fields:
        rows.append("field\t%d\t%#x\t%s\t%+d\t%s\t%s\t%#x\t%#x" % (
            r["offset"], insn.address, form, r["addend"], r["kind"], r["symbol"], effective, resolved))
    for symbol, address in sorted(symbols.items(), key=lambda kv: kv[1]):
        rows.append("target\t%#x\t%s\t%s" % (address, symbol, identity(img, dyn, symbol, address)))
    # The object's cleanup table (records.json) against #115's eight entries.
    entries = struct.unpack_from("<%di" % TAGS, img.blob, img.offset(TABLE))
    local = [TABLE + e - START for e in entries]
    require(local == record["object"]["cleanup_offsets"], "cleanup table offsets")
    rows.append("table\t%#x\t%s" % (TABLE, ",".join(map(str, local))))
    return rows, metrics


# ---------------------------------------------------------------------------------------------
# Part B: the encoder interpreted over every result tag.

OUT = x.HEAP_BASE + 0x1000      # the caller's output Vec slot (future+0x150 in 0x5a645e0)
VALUE = x.HEAP_BASE + 0x2000    # the borrowed greeting (future+0x98)
PAYLOAD = x.HEAP_BASE + 0x3000  # heap blocks owned by the Result
FIRST, SECOND = (100, 5), (103, 7)


def words(tag):
    """Result<Vec<u8>, EncodeError> payload words +8, +0x10, +0x18 for one tag (layout read off the arms)."""
    return {
        0: (0, 0, 0),
        1: (0x93ACBA, 29, 0),             # RefCellAlreadyBorrowed: no heap block
        2: (0x93ACBA, 29, 0),             # Other(&'static str)
        3: (8, PAYLOAD, 8),               # OtherString: cap +8, ptr +0x10, len +0x18
        4: (0, 0, 0),
        5: (7, PAYLOAD + 1, 0),           # Io: index +8, io::Error repr +0x10 (custom, tag bits 01)
        6: (0x93ACBA, 29, 0),             # LockFailed
        7: (PAYLOAD, 1, 500),             # InvalidSystemTime: Box<SystemTime> +8, SystemTimeError +0x10
        8: (1, PAYLOAD, 1),               # Ok(Vec): cap +8, ptr +0x10, len +0x18
    }[tag]


def cases():
    for tag in range(9):
        yield "tag%d" % tag, dict(mode=0, once=3, tag=tag, words=words(tag), payload=b"\x02")
    yield "tag3_cap0", dict(mode=0, once=3, tag=3, words=(0, 1, 0), payload=b"")
    for kind in (4, 5):
        yield "tag8_kind%d" % kind, dict(mode=0, once=3, tag=8, words=(1, PAYLOAD, 1), payload=bytes([kind]))
    yield "tag8_three_bytes", dict(mode=0, once=3, tag=8, words=(16, PAYLOAD, 3), payload=b"\x00\xfb\x07")
    for once in (3, 0):
        for tag in (0, 3, 5, 7, 8):
            yield "mode1_once%d_tag%d" % (once, tag), dict(mode=1, once=once, tag=tag, words=words(tag), payload=b"\x02")


class Run:
    def __init__(self, m, case, table_patch=None):
        self.case, self.events, self.now_calls = case, [], 0
        self.m = m
        hooks = {SDALLOCX_SLOT: self.on_sdallocx, ONCE_SLOT: self.on_once, PANIC_SLOT: self.on_fatal}
        for index, slot in enumerate(hooks):
            mark = x.MARK_BASE + 0x900 + 0x10 * index
            m.memory.statics[slot] = mark
            m.slots[mark] = hooks[slot]
        m.calls[NOW] = self.on_now
        m.calls[HELPER] = self.on_helper
        m.calls[SUB] = self.on_sub
        m.calls[DROP_IO] = self.on_drop_io
        m.memory.statics[ONCE_WORD] = case["once"]
        for index in range(TAGS):
            m.memory.statics.pop(TABLE + 4 * index, None)
        for index, value in (table_patch or {}).items():
            m.memory.statics[TABLE + 4 * index] = value & 0xFFFFFFFF
        m.memory.reset(0x4000)

    def on_fatal(self, cpu):
        raise x.Panicked("panic_in_cleanup slot reached")

    def on_now(self, cpu):
        require(cpu.regs[x.RDI] & 0xFFFFFFFF == 1, "CLOCK_MONOTONIC")
        secs, nanos = (FIRST, SECOND)[min(self.now_calls, 1)]
        self.now_calls += 1
        cpu.regs[x.RAX], cpu.regs[x.RDX] = secs, nanos
        cpu.keep_rdx = True
        self.events.append("now")

    def on_helper(self, cpu):
        r, mem, case = cpu.regs, cpu.memory, self.case
        require(r[x.RSI] == r[x.RDI] + 0x20 and mem.read(r[x.RSI], 8) == VALUE, "helper gets &slot holding the value")
        require(r[x.RDX] & 0xFF == case["mode"], "helper mode")
        mem.put_bytes(r[x.RDI], struct.pack("<4Q", case["tag"], *case["words"]))
        self.result_at = r[x.RDI]
        self.events.append("encode_in_place(mode %d)" % case["mode"])

    def on_sub(self, cpu):
        r, mem = cpu.regs, cpu.memory
        end = (mem.read(r[x.RSI], 8), mem.read(r[x.RSI] + 8, 4))
        start = (mem.read(r[x.RDX], 8), mem.read(r[x.RDX] + 8, 4))
        require((end, start) == (SECOND, FIRST), "sub_timespec(&end, &start)")
        mem.put_bytes(r[x.RDI], struct.pack("<QQI", 0, 3, 2))
        self.events.append("sub_timespec")

    def on_sdallocx(self, cpu):
        r = cpu.regs
        self.events.append("sdallocx(%s,%d,%d)" % (self.name(r[x.RDI]), r[x.RSI], r[x.RDX] & 0xFFFFFFFF))

    def on_drop_io(self, cpu):
        self.events.append("drop_io_error(%s)" % self.name(cpu.regs[x.RDI]))

    def on_once(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == ONCE_WORD and r[x.RSI] & 0xFF == 1 and r[x.RCX] == CLOSURE_VTABLE and r[x.R8] == ONCE_LOCATION,
                "Once::call(&ONCE, ignore_poison, &mut closure, vtable, location)")
        require(mem.read(mem.read(r[x.RDX], 8), 8) == CELL, "closure captures &cell")
        self.events.append("once_call(force)")

    @staticmethod
    def word(value):
        return Run.name(value) if value >= 0x10000 else str(value)

    @staticmethod
    def name(value):
        if PAYLOAD <= value < PAYLOAD + 0x100:
            return "payload+%d" % (value - PAYLOAD)
        return "%#x" % value

    def go(self):
        m, case = self.m, self.case
        m.memory.put_bytes(PAYLOAD, case["payload"].ljust(16, b"\xcc"))
        m.memory.put_bytes(VALUE, b"\x42" * 8)
        rax = m.run(START, {x.RDI: OUT, x.RSI: VALUE, x.RDX: case["mode"]})
        require(rax == OUT, "returns the output pointer")
        cap, ptr, length = struct.unpack("<3Q", m.memory.bytes_at(OUT, 24))
        if not length:
            return (cap, ptr, length), "-"
        if not (PAYLOAD <= ptr and ptr + length <= PAYLOAD + 16):
            return (cap, ptr, length), "outside the payload block"
        return (cap, ptr, length), m.memory.bytes_at(ptr, length).hex()


HEADER = "case\tmode\tonce_state\ttag\tresult_words\tout_cap\tout_ptr\tout_len\tout_bytes\tevents"


def render(img, patches=None, table_patch=None, strict=True):
    """One row per case. Under a control (strict=False) a refused case keeps its row with the reason."""
    rows = []
    for name, case in cases():
        machine = x.Machine(img, patches)
        machine.step_limit = 2000
        run = Run(machine, case, table_patch)
        try:
            (cap, ptr, length), content = run.go()
        except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as error:
            if strict:
                raise
            rows.append("%s\trejected: %s: %s" % (name, type(error).__name__, str(error)[:60]))
            continue
        rows.append("\t".join(str(v) for v in (
            name, case["mode"], case["once"], case["tag"], ",".join(Run.word(w) for w in case["words"]),
            Run.word(cap), Run.name(ptr), Run.word(length), content, ",".join(run.events))))
    return rows


# ---------------------------------------------------------------------------------------------
# Static facts: callers, the caller's mode argument, extents.

def census(img):
    base, data = img.text_bytes()
    a = np.frombuffer(data, dtype=np.uint8)
    n = len(a) - 8
    head = a[:n]

    def targets(at, opcode_len, size):
        d = (a[at + opcode_len].astype(np.int64) | (a[at + opcode_len + 1].astype(np.int64) << 8)
             | (a[at + opcode_len + 2].astype(np.int64) << 16) | (a[at + opcode_len + 3].astype(np.int64) << 24))
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        return base + at + size + d

    branch_at = np.nonzero((head == 0xE8) | (head == 0xE9))[0]
    branch_to = targets(branch_at, 1, 5)
    lea_at = np.nonzero(((head & 0xFB) == 0x48) & (a[1:n + 1] == 0x8D) & ((a[2:n + 2] & 0xC7) == 0x05))[0]
    lea_to = targets(lea_at, 3, 7)
    rows = []
    for target in (START, HELPER):
        calls = [base + int(i) for i in branch_at[branch_to == target]]
        leas = [base + int(i) for i in lea_at[lea_to == target]]
        slots = sorted(s for s, v in img.relative().items() if v == target)
        rows.append("census\t%#x\trel32 %s\tlea %s\tRELATIVE %s" % (
            target, ",".join(map(hex, calls)) or "-", ",".join(map(hex, leas)) or "-", ",".join(map(hex, slots)) or "-"))
        require(calls == ([CALL_SITE] if target == START else [START + 0x30]) and not leas and not slots,
                "single caller of %#x" % target)
    return rows


def caller_mode(img):
    """Which values can reach edx at the call 0x5a646b2: every write that can cover future+0x491."""
    lo, hi = CALLER_FDE
    require(img.fde(CALL_SITE) == CALLER_FDE, "caller FDE")
    insns = body(img, lo, hi)
    rows = []
    for va in (0x5A64647, 0x5A64656, 0x5A6465B, 0x5A64693, 0x5A646AF, CALL_SITE):
        rows.append("caller\t%#x\t%s" % (va, text(insns[va])))
    writes = []
    for va, insn in sorted(insns.items()):
        for op in insn.operands:
            if op.type != capstone.x86.X86_OP_MEM or not op.access & capstone.CS_AC_WRITE:
                continue
            base = insn.reg_name(op.mem.base) if op.mem.base else None
            lo_off = {"rbx": 0, "r13": 0x490}.get(base)
            if lo_off is not None and lo_off + op.mem.disp <= 0x491 < lo_off + op.mem.disp + op.size:
                writes.append("%#x:%s" % (va, text(insn)))
    rows.append("caller\twrites_covering_future+0x491\t%s" % " | ".join(writes))
    require(writes == ["0x5a64647:mov word ptr [rbx + 0x490], 0"], "only the state-0 store writes the mode byte")
    return rows


def static_rows(img):
    require(img.exact_fde(START) == (START, END), "encoder FDE")
    rows = ["fde\t%#x\t%#x\t%d" % (START, END, END - START)]
    return rows + census(img) + caller_mode(img)


# ---------------------------------------------------------------------------------------------
# Part C: controls.

ENCODER_PATCHES = [
    ("ok_tag_compare_7", {0x5861A36: 0x07}, 0x08),         # cmp rcx, 8 -> cmp rcx, 7
    ("empty_vec_pointer_2", {0x5861A61: 0x02}, 0x01),      # mov qword ptr [rbx + 8], 1 -> 2
    ("box_free_size_8", {0x5861A88: 0x08}, 0x10),          # mov esi, 0x10 -> 8
    ("string_cap_test_jne", {0x5861A80: 0x75}, 0x74),      # je -> jne after test rax, rax
    ("mode_test_jne", {0x5861A1F: 0x75}, 0x74),            # je -> jne after test bpl, bpl
    ("once_complete_test_je", {0x5861A2A: 0x84}, 0x85),    # jne -> je after test eax, eax
    ("ok_len_from_0x10", {0x5861A3D: 0x10}, 0x18),         # mov rax, [rsp + 0x18] -> [rsp + 0x10]
    ("helper_slot_0x28", {0x58619DD: 0x28}, 0x20),         # lea rsi, [rsp + 0x20] -> [rsp + 0x28]
]
TABLE_PATCHES = [
    ("table3_to_return", {3: 241 + START - TABLE}),        # tag 3 no longer frees the String
    ("table5_to_box_arm", {5: 215 + START - TABLE}),       # tag 5 takes the 16-byte free
    ("table7_to_string_arm", {7: 205 + START - TABLE}),    # tag 7 takes the String free
]


def record_controls(img, dyn, source, record, metrics):
    rows = []
    relocations = record["object"]["relocations"]
    target = img.blob[img.offset(START):img.offset(END)]
    flips = [("flip_non_relocation_byte_0", 0), ("flip_equal_field_byte_31", 31)]
    for name, offset in flips:
        changed = bytearray(source)
        changed[offset] ^= 1
        got = compare(bytes(changed), target, relocations)
        rows.append("comparison\t%s\traw %d/%d, non-relocation %d/%d, outside fields %s" % (
            name, got["raw_equal"], got["bytes"], got["non_relocation_equal"], got["non_relocation_bytes"],
            ",".join(map(str, got["differing_outside_fields"])) or "-"))
    mutations = [
        ("shift_field_28_to_29", lambda rs: rs[0].update(offset=29)),
        ("swap_now_and_sub_timespec", lambda rs: (rs[0].update(symbol=rs[3]["symbol"]), rs[3].update(
            symbol=record["object"]["relocations"][0]["symbol"]))),
        ("addend_115_to_minus_4", lambda rs: rs[4].update(addend=-4)),
        ("kind_227_to_plt32", lambda rs: rs[6].update(kind=R_PLT32)),
        ("kind_28_to_pc32", lambda rs: rs[0].update(kind=R_PC32)),
    ]
    for name, mutate in mutations:
        rs = copy.deepcopy(relocations)
        mutate(rs)
        try:
            got = compare(source, target, rs)
            resolve(img, dyn, rs)
            outside = got["differing_outside_fields"]
            require(outside, "%s accepted" % name)
            result = "differing bytes outside fields %s" % ",".join(map(str, outside))
        except Mismatch as error:
            result = "rejected: %s" % str(error)[:90]
        rows.append("record\t%s\t%s" % (name, result))
    return rows


def emulation_controls(img, vectors):
    rows = []
    for name, patch, original in ENCODER_PATCHES:
        for va in patch:
            require(img.blob[img.offset(va)] == original, "control %s original byte" % name)
        rows.append("encoder\t%s\t%s\t%s" % (name, ",".join("%#x=%02x" % kv for kv in patch.items()),
                                             outcome(render(img, patch, strict=False), vectors)))
    for name, patch in TABLE_PATCHES:
        rows.append("table\t%s\t%s\t%s" % (name, ",".join("[%d]->0x58619b0+%d" % (k, TABLE + v - START)
                                                            for k, v in patch.items()),
                                           outcome(render(img, None, patch, strict=False), vectors)))
    return rows


def outcome(got, baseline):
    require(len(got) == len(baseline), "one row per case")
    changed = [p.split("\t")[0] for p, q in zip(got, baseline) if p != q]
    refused = sum("\trejected: " in p for p in got)
    require(changed, "control changed nothing")
    return "changed %d/%d rows (%d refused): %s" % (len(changed), len(baseline), refused, ",".join(changed))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == SHA256, "target digest")
    for name, digest in SUBJECT_SHA256.items():
        got = hashlib.sha256((SUBJECT / name).read_bytes()).hexdigest()
        require(got == digest, "subject %s digest %s" % (name, got))
    img = x.Image(blob)
    dyn = Dyn(img)
    source = bytes.fromhex((SUBJECT / "rebuilt.hex").read_text().strip())
    record = json.loads((SUBJECT / "records.json").read_text())
    require(record["target_sha256"] == SHA256 and (record["start"], record["end"]) == (START, END), "subject scope")
    comparison, metrics = comparison_rows(img, dyn, source, record)
    vectors = render(img)
    outputs = {
        "comparison.tsv": comparison,
        "facts.tsv": static_rows(img),
        "vectors.tsv": [HEADER] + vectors,
        "controls.tsv": record_controls(img, dyn, source, record, metrics) + emulation_controls(img, vectors),
    }
    status = 0
    for name, rows in outputs.items():
        data = "\n".join(rows) + "\n"
        if args.write:
            (HERE / name).write_text(data)
        elif not (HERE / name).exists() or (HERE / name).read_text() != data:
            print("DIFF " + name)
            status = 1
    print("raw %d/%d, non-relocation %d/%d, differing %d (outside fields %d); vectors %d; controls %d" % (
        metrics["raw_equal"], metrics["bytes"], metrics["non_relocation_equal"], metrics["non_relocation_bytes"],
        metrics["differing"], len(metrics["differing_outside_fields"]), len(vectors), len(outputs["controls.tsv"])))
    print("FAIL" if status else ("WROTE" if args.write else "PASS"))
    return status


if __name__ == "__main__":
    sys.exit(main())
