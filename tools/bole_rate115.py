#!/usr/bin/env python3
"""Reconstruct node #115 BOLE utilization and the kinked borrow rate: four bodies run from the ELF bytes against a written rule list.

0x36a08b0 and 0x36a09f0 give the utilization as a Result (word / 1e10 and f64 / 1e14). 0x36a0b30 and 0x36a0d80 turn a token record into the
two slope rate (rate / 1e10 and f64 / 1e14). The real bytes run in a small x86-64 evaluator with the 128 bit divide as a recording stub, a
separately written rule list predicts every result and every divide request, and every reached conditional, immediate and field offset of
the subject code is edited. The rule list of the #94 packet is kept as a switch and shown to disagree with the #115 bytes. No objdump or
readelf output is parsed and the binary is never executed. Standard library only.

    python3 tools/bole_rate115.py --out <dir>
"""

import argparse
import bisect
import collections
import fractions
import hashlib
import json
import math
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)
VOLATILE = (RCX, RSI, RDI, R8, R9, R10, R11)
CALLEE_SAVED = (RBX, RBP, R12, R13, R14, R15)
MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}
SIGN = {1: 0x80, 2: 0x8000, 4: 0x80000000, 8: 0x8000000000000000}
STACK_MARK = 0xA5
STACK_TOP = 0x7FF000000
STACK_SIZE = 0x8000
HEAP_BASE = 0x600000000
HEAP_SIZE = 0x20000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 200000
MUTANT_STEP_LIMIT = 20000


class EvidenceError(Exception):
    pass


class Halt(Exception):
    pass


class Panicked(Exception):
    pass


class Image:
    """Section, relocation and FDE views of one ELF byte string, through the shared parsers."""

    def __init__(self, blob):
        self.blob = blob
        self.relative_map = None
        self.sections = sections(blob)
        # SHT_NOBITS sections have no file bytes, so they never resolve an address.
        self.mapped = sorted((s for s in self.sections if s["type"] != 8 and s["address"] and s["size"]),
                             key=lambda s: s["address"])
        self.named = {s["name"]: s for s in self.sections}
        _, fdes = eh_frame_records(blob, self.sections)
        ends = {}
        for row in fdes:
            ends[row["start"]] = max(ends.get(row["start"], 0), row["end"])
        self.fde_ends = ends
        self.starts = sorted(ends)

    def offset(self, va):
        if type(va) is not int:
            raise ValueError('Image.offset requires exact int va')
        for section in self.mapped:
            if section["address"] <= va < section["address"] + section["size"]:
                return va - section["address"] + section["offset"]
        raise EvidenceError("address outside file-backed sections: %#x" % va)

    def fde(self, va):
        index = bisect.bisect_right(self.starts, va) - 1
        if index < 0 or va >= self.fde_ends[self.starts[index]]:
            raise EvidenceError("address outside every FDE: %#x" % va)
        return self.starts[index], self.fde_ends[self.starts[index]]

    def exact_fde(self, va):
        start, end = self.fde(va)
        if start != va:
            raise EvidenceError("not an FDE start: %#x" % va)
        return start, end

    def text_bytes(self):
        text = self.named[".text"]
        return text["address"], bytes(self.blob[text["offset"]:text["offset"] + text["size"]])

    def relocations(self):
        """Yield (slot, type, addend, symbol index) for .rela.dyn."""
        rela = self.named[".rela.dyn"]
        if rela["size"] % 24:
            raise EvidenceError("truncated RELA section")
        for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.blob, at)
            yield slot, info & 0xFFFFFFFF, addend, info >> 32

    def relative(self):
        if self.relative_map is None:
            self.relative_map = {slot: addend for slot, kind, addend, _ in self.relocations() if kind == 8}
        return self.relative_map

    def location(self, slot, relative):
        """Decode one Location record; the path is kept only below the crate or std root."""
        size, line, column = struct.unpack_from("<QII", self.blob, self.offset(slot) + 8)
        start = self.offset(relative[slot])
        path = bytes(self.blob[start:start + size]).decode()
        for marker in ("/l1/", "/library/"):
            if marker in path:
                path = path[path.rindex(marker) + 1:]
                break
        return path, line, column


def load_image(path=BINARY, expected=SHA256):
    blob = pathlib.Path(path).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != expected:
        raise EvidenceError("binary SHA-256 mismatch: %s" % digest)
    return Image(blob)


def to_float(bits):
    if type(bits) is not int or not 0 <= bits <= MASK[8]:
        raise ValueError('to_float requires exact int qword bits')
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def to_bits(value):
    if type(value) is not float:
        raise ValueError('to_bits requires exact float value')
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Insn:
    __slots__ = ("va", "size", "op", "a", "b", "width", "cc", "target", "next", "imm_at", "imm_size", "rip_at", "data")

    def __init__(self, va, size, op, a=None, b=None, width=8, cc=None, target=None, imm=None, rip_at=None):
        self.va, self.size, self.op, self.a, self.b = va, size, op, a, b
        self.width, self.cc, self.target = width, cc, target
        self.next = va + size
        self.imm_at, self.imm_size = imm if imm else (None, None)
        self.rip_at = rip_at


GROUP1 = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
SHIFTS = {0: "rol", 1: "ror", 2: "rcl", 3: "rcr", 4: "shl", 5: "shr", 7: "sar"}


def decode(read, va):
    """Decode one instruction at va; read(va, n) returns n code bytes."""
    window = read(va, 16)
    pos, rex, opsize, rep, repne = 0, 0, False, False, False
    while True:
        byte = window[pos]
        if byte == 0x66:
            opsize = True
        elif byte == 0xF3:
            rep = True
        elif byte == 0xF2:
            repne = True
        elif byte != 0x2E:
            break
        pos += 1
    if 0x40 <= window[pos] <= 0x4F:
        rex = window[pos]
        pos += 1
    wide = bool(rex & 8)
    width = 8 if wide else (2 if opsize else 4)
    byte = window[pos]
    pos += 1
    imm = None
    rip_at = None

    def modrm(vector=False):
        nonlocal pos, rip_at
        mod_rm = window[pos]
        pos += 1
        mod, reg, rm = mod_rm >> 6, ((mod_rm >> 3) & 7) | ((rex & 4) << 1), mod_rm & 7
        if mod == 3:
            return reg, ("x" if vector else "r", rm | ((rex & 1) << 3))
        base, index, scale, rip = None, None, 1, False
        if rm == 4:
            sib = window[pos]
            pos += 1
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | ((rex & 2) << 2)
            if index == 4:
                index = None
            base = (sib & 7) | ((rex & 1) << 3)
            if sib & 7 == 5 and mod == 0:
                base = None
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
                return reg, ("m", base, index, scale, disp, False)
        elif rm == 5 and mod == 0:
            rip = True
        else:
            base = rm | ((rex & 1) << 3)
        disp = 0
        if mod == 1:
            disp = struct.unpack_from("<b", window, pos)[0]
            pos += 1
        elif mod == 2 or rip:
            if rip:
                rip_at = pos
            disp = struct.unpack_from("<i", window, pos)[0]
            pos += 4
        return reg, ("m", base, index, scale, disp, rip)

    def immediate(size):
        nonlocal pos, imm
        value = struct.unpack_from({1: "<b", 2: "<h", 4: "<i", 8: "<q"}[size], window, pos)[0]
        imm = (pos, size)
        pos += size
        return value

    def finish(op, a=None, b=None, w=None, cc=None, target=None):
        size = pos
        if (width if w is None else w) == 1 and not rex:
            for operand in (a, b):
                if operand and operand[0] == "r" and 4 <= operand[1] <= 7:
                    raise EvidenceError("high byte register at %#x" % va)

        def fix(operand):
            if operand and operand[0] == "m" and operand[5]:
                return ("m", None, None, 1, va + size + operand[4], False)
            return operand
        return Insn(va, size, op, fix(a), fix(b), width if w is None else w, cc, target, imm, rip_at)

    if 0x50 <= byte <= 0x57:
        return finish("push", ("r", (byte & 7) | ((rex & 1) << 3)), w=2 if opsize and not wide else 8)
    if 0x58 <= byte <= 0x5F:
        return finish("pop", ("r", (byte & 7) | ((rex & 1) << 3)), w=2 if opsize and not wide else 8)
    if byte < 0x40 and byte & 7 < 4:
        name = GROUP1[byte >> 3]
        w = 1 if not byte & 1 else width
        reg, rm = modrm()
        if byte & 2:
            return finish(name, ("r", reg), rm, w)
        return finish(name, rm, ("r", reg), w)
    if byte < 0x40 and byte & 7 in (4, 5):
        w = 1 if byte & 7 == 4 else width
        value = immediate(1 if w == 1 else 2 if w == 2 else 4)
        return finish(GROUP1[byte >> 3], ("r", RAX), ("i", value), w)
    if byte == 0x63:
        reg, rm = modrm()
        return finish("movsxd", ("r", reg), rm, width)
    if 0x70 <= byte <= 0x7F:
        rel = immediate(1)
        return finish("jcc", cc=byte & 15, target=va + pos + rel)
    if byte in (0x80, 0x81, 0x83):
        reg, rm = modrm()
        w = 1 if byte == 0x80 else width
        value = immediate(4 if byte == 0x81 and w != 2 else 2 if byte == 0x81 else 1)
        return finish(GROUP1[reg & 7], rm, ("i", value), w)
    if byte in (0x84, 0x85):
        reg, rm = modrm()
        return finish("test", rm, ("r", reg), 1 if byte == 0x84 else width)
    if byte in (0x88, 0x89, 0x8A, 0x8B):
        reg, rm = modrm()
        w = 1 if not byte & 1 else width
        if byte & 2:
            return finish("mov", ("r", reg), rm, w)
        return finish("mov", rm, ("r", reg), w)
    if byte == 0x8D:
        reg, rm = modrm()
        if rm[0] == "r":
            raise EvidenceError("lea register operand at %#x" % va)
        return finish("lea", ("r", reg), rm, width)
    if 0x90 <= byte <= 0x97:
        reg = (byte & 7) | ((rex & 1) << 3)
        if reg == RAX:
            return finish("nop")
        return finish("xchg", ("r", RAX), ("r", reg), width)
    if byte == 0x6A:
        value = immediate(1)
        return finish("pushi", ("i", value), w=8)
    if byte == 0x98:
        return finish("cdqe" if wide else "cbw" if opsize else "cwde")
    if byte in (0xF5, 0xF8, 0xF9):
        return finish({0xF5: "cmc", 0xF8: "clc", 0xF9: "stc"}[byte], w=1)
    if byte == 0x99:
        return finish("cqo" if wide else "cwd" if opsize else "cdq")
    if byte == 0xA8:
        value = immediate(1)
        return finish("test", ("r", RAX), ("i", value), 1)
    if 0xB0 <= byte <= 0xB7:
        reg = (byte & 7) | ((rex & 1) << 3)
        value = immediate(1)
        return finish("mov", ("r", reg), ("i", value & 0xFF), 1)
    if 0xB8 <= byte <= 0xBF:
        reg = (byte & 7) | ((rex & 1) << 3)
        value = immediate(8 if wide else 2 if opsize else 4)
        return finish("mov", ("r", reg), ("i", value & MASK[width]), width)
    if byte == 0x69:
        reg, rm = modrm()
        value = immediate(2 if width == 2 else 4)
        return finish("imul3", ("r", reg), rm, width, target=value)
    if byte == 0x6B:
        reg, rm = modrm()
        value = immediate(1)
        return finish("imul3", ("r", reg), rm, width, target=value)
    if byte in (0xD3, 0xD2):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("r", RCX), 1 if byte == 0xD2 else width)
    if byte in (0xD1, 0xD0):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("i", 1), 1 if byte == 0xD0 else width)
    if byte in (0xC1, 0xC0):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        value = immediate(1) & 0xFF
        return finish(SHIFTS[reg & 7], rm, ("i", value), 1 if byte == 0xC0 else width)
    if byte == 0xC3:
        return finish("ret")
    if byte == 0xCC:
        return finish("int3")
    if byte in (0xC6, 0xC7):
        reg, rm = modrm()
        if reg & 7:
            raise EvidenceError("mov imm group reg field at %#x" % va)
        w = 1 if byte == 0xC6 else width
        value = immediate(1 if w == 1 else 2 if w == 2 else 4)
        return finish("mov", rm, ("i", value & MASK[w]), w)
    if byte == 0xE8:
        rel = immediate(4)
        return finish("call", target=va + pos + rel)
    if byte == 0xE9:
        rel = immediate(4)
        return finish("jmp", target=va + pos + rel)
    if byte == 0xEB:
        rel = immediate(1)
        return finish("jmp", target=va + pos + rel)
    if byte in (0xF6, 0xF7):
        reg, rm = modrm()
        w = 1 if byte == 0xF6 else width
        kind = reg & 7
        if kind in (0, 1):
            value = immediate(1 if w == 1 else 2 if w == 2 else 4)
            return finish("test", rm, ("i", value), w)
        if kind in (2, 3, 4, 5, 6, 7):
            return finish({2: "not", 3: "neg", 4: "mul", 5: "imul1", 6: "div", 7: "idiv"}[kind], rm, w=w)
        raise EvidenceError("unsupported group 3 opcode at %#x" % va)
    if byte in (0xFE, 0xFF):
        reg, rm = modrm()
        kind = reg & 7
        w = 1 if byte == 0xFE else width
        if kind in (0, 1):
            return finish("inc" if kind == 0 else "dec", rm, w=w)
        if byte == 0xFF and kind == 2:
            return finish("calli", rm, w=8)
        if byte == 0xFF and kind == 4:
            return finish("jmpi", rm, w=8)
        if byte == 0xFF and kind == 6:
            return finish("pushm", rm, w=8)
        raise EvidenceError("unsupported group 5 opcode at %#x" % va)
    if byte == 0x0F:
        two = window[pos]
        pos += 1
        if two == 0xC6 and not opsize and not repne and not rep:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufps", ("x", reg), rm, 16, target=value)
        if two == 0x0B:
            return finish("ud2")
        if 0xC8 <= two <= 0xCF:
            return finish("bswap", ("r", (two & 7) | ((rex & 1) << 3)), w=width)
        if two == 0xC6 and opsize and not repne and not rep:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufpd", ("x", reg), rm, 16, target=value)
        if two == 0x51:
            reg, rm = modrm(True)
            if repne:
                return finish("sqrtsd", ("x", reg), rm, 8)
            if rep:
                return finish("sqrtss", ("x", reg), rm, 4)
            if opsize:
                return finish("sqrtpd", ("x", reg), rm, 16)
            return finish("sqrtps", ("x", reg), rm, 16)
        if two == 0x5A:
            reg, rm = modrm(True)
            if rep:
                return finish("cvtss2sd", ("x", reg), rm, 4)
            if repne:
                return finish("cvtsd2ss", ("x", reg), rm, 8)
            if opsize:
                return finish("cvtpd2ps", ("x", reg), rm, 16)
            return finish("cvtps2pd", ("x", reg), rm, 8)
        if two == 0xC2 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("cmppd", ("x", reg), rm, 16, target=value)
        if two == 0x50 and opsize:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("movmskpd memory operand at %#x" % va)
            return finish("movmskpd", ("r", reg), rm, 4)
        if two == 0x73 and opsize:
            reg, rm = modrm(True)
            if reg & 7 != 2:
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrlq", rm, ("i", value), 16)
        if two in (0xA3, 0xAB, 0xB3, 0xBB):
            reg, rm = modrm()
            return finish({0xA3: "bt", 0xAB: "btsr", 0xB3: "btr", 0xBB: "btc"}[two],
                          rm, ("r", reg), width)
        if two == 0xBA:
            reg, rm = modrm()
            if reg & 7 not in (4, 5, 6, 7):
                raise EvidenceError("unsupported bit test at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({4: "bt", 5: "btsr", 6: "btr", 7: "btc"}[reg & 7],
                          rm, ("i", value), width)
        if two == 0x1F:
            modrm()
            return finish("nop")
        if two == 0x1E and rep and window[pos] == 0xFA:
            pos += 1
            return finish("nop")                                      # endbr64
        if two == 0x18 and not (opsize or rep or repne):
            # PREFETCHNTA/T0/T1/T2 m8: a cache hint only. The address is
            # never dereferenced and a bad one faults nothing, so the
            # interpreter state is untouched; /4-/7 are reserved hints.
            reg, rm = modrm()
            if rm[0] != "m":
                raise EvidenceError("prefetch register operand at %#x" % va)
            return finish({0: "prefetchnta", 1: "prefetcht0",
                           2: "prefetcht1", 3: "prefetcht2"}.get(reg & 7, "nop"))
        if 0x19 <= two <= 0x1E and not (two == 0x1E and rep):
            modrm()                                                   # hint nop
            return finish("nop")
        if two == 0xAE and not (opsize or rep or repne) and window[pos] in (0xE8, 0xF0, 0xF8):
            # LFENCE/MFENCE/SFENCE: ordering only, no interpreter state
            # in this single-threaded model. Other group-15 forms
            # (fxsave, ldmxcsr, clflush, ...) stay undecodable.
            fence = {0xE8: "lfence", 0xF0: "mfence", 0xF8: "sfence"}[window[pos]]
            pos += 1
            return finish(fence)
        if two == 0x3A and opsize and not rep and not repne and window[pos] in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22, 0x40, 0x41):
            three = window[pos]
            pos += 1
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            name = {0x08: "roundps", 0x09: "roundpd", 0x0A: "roundss", 0x0B: "roundsd", 0x0C: "blendps", 0x0D: "blendpd", 0x0E: "pblendw", 0x0F: "palignr", 0x14: "pextrb", 0x15: "pextrw3a", 0x16: "pextrq" if wide else "pextrd", 0x17: "extractps", 0x20: "pinsrb", 0x21: "insertps", 0x22: "pinsrq" if wide else "pinsrd", 0x40: "dpps", 0x41: "dppd"}[three]
            if three in (0x14, 0x15, 0x16, 0x17):
                if rm[0] == "x":
                    rm = ("r", rm[1])
                return finish(name, ("x", reg), rm, 16, target=value)
            if three in (0x20, 0x22) and rm[0] == "x":
                rm = ("r", rm[1])
            return finish(name, ("x", reg), rm, 16, target=value)
        if two == 0x71 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (2, 4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({2: "psrlw", 4: "psraw", 6: "psllw"}[reg & 7], rm, ("i", value), 16)
        if two == 0x17 and not rep and not repne:
            reg, rm = modrm(True)
            if rm[0] == "x":
                raise EvidenceError("movhps register operand at %#x" % va)
            return finish("movhpsout", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and repne:
            reg, rm = modrm(True)
            if two == 0x10:
                return finish("movsd", ("x", reg), rm, 8)
            return finish("movsd", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and rep:
            reg, rm = modrm(True)
            if two == 0x10:
                return finish("movss", ("x", reg), rm, 4)
            return finish("movss", rm, ("x", reg), 4)
        if two in (0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F):
            reg, rm = modrm(True)
            if two in (0x10, 0x28, 0x6F):
                return finish("movx", ("x", reg), rm, 16)
            return finish("movx", rm, ("x", reg), 16)
        vector = {(0x57, False): "xorps", (0x57, True): "xorps", (0xEF, True): "xorps", (0x15, True): "unpckhpd", (0x5C, True): "subpd",
                  (0x54, True): "andpd", (0xFD, True): "paddw", (0xF9, True): "psubw", (0xFA, True): "psubd", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x60, True): "punpcklbw",
                  (0x74, True): "pcmpeqb", (0x76, True): "pcmpeqd", (0x14, False): "punpckldq", (0x6C, True): "punpcklqdq",
                  (0xDB, True): "andpd", (0xEB, True): "orpd", (0x58, True): "addpd", (0x5E, True): "divpd"}
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and repne:
            reg, rm = modrm(True)
            return finish({0x58: "addsd", 0x59: "mulsd", 0x5C: "subsd", 0x5D: "minsd", 0x5E: "divsd", 0x5F: "maxsd"}[two], ("x", reg), rm, 8)
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and rep and not repne:
            reg, rm = modrm(True)
            return finish({0x58: "addss", 0x59: "mulss", 0x5C: "subss", 0x5D: "minss", 0x5E: "divss", 0x5F: "maxss"}[two], ("x", reg), rm, 4)
        if two in (0x54, 0x55, 0x56, 0x15) and not opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish({0x54: "andps", 0x55: "andnps", 0x56: "orps",
                           0x15: "unpckhps"}[two], ("x", reg), rm, 16)
        if two in (0x68, 0x69, 0x6a, 0x6d, 0x63, 0x6b, 0x67) and opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish({0x68: "punpckhbw", 0x69: "punpckhwd", 0x6a: "punpckhdq", 0x6d: "punpckhqdq", 0x63: "packsswb", 0x6b: "packssdw", 0x67: "packuswb"}[two], ("x", reg), rm, 16)
        if two in (0x61, 0x75, 0x64, 0x65, 0x66) and opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish({0x61: "punpcklwd", 0x75: "pcmpeqw", 0x64: "pcmpgtb", 0x65: "pcmpgtw", 0x66: "pcmpgtd"}[two], ("x", reg), rm, 16)
        if (two, opsize) in vector:
            reg, rm = modrm(True)
            return finish(vector[(two, opsize)], ("x", reg), rm, 16)
        if two == 0x2C and repne:
            reg, rm = modrm(True)
            return finish("cvttsd2si", ("r", reg), rm, width)
        if two == 0x2A and repne:
            reg, rm = modrm()
            return finish("cvtsi2sd", ("x", reg), rm, width)
        if two == 0xC4 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 7
            if rm[0] == "x":
                rm = ("r", rm[1])
            return finish("pinsrw", ("x", reg), rm, 16, target=value)
        if two in (0x2E, 0x2F) and not rep and not repne:
            reg, rm = modrm(True)
            if opsize:
                return finish("ucomisd" if two == 0x2E else "comisd",
                              ("x", reg), rm, 8)
            return finish("ucomiss" if two == 0x2E else "comiss",
                          ("x", reg), rm, 4)
        if two == 0x6E and opsize and not wide:
            reg, rm = modrm()
            return finish("movd", ("x", reg), rm, 4)
        if two == 0x70 and (opsize or repne):
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("pshuflw" if repne else "pshufd", ("x", reg), rm, 16, target=value)
        if two == 0xD7 and opsize:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("pmovmskb memory operand at %#x" % va)
            return finish("pmovmskb", ("r", reg), rm, 4)
        if two == 0xBC:
            reg, rm = modrm()
            return finish("tzcnt" if rep else "bsf", ("r", reg), rm, width)
        if two == 0x7E and rep:
            reg, rm = modrm(True)
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x6E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x7E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", rm, ("x", reg), 8)
        if two == 0x38:
            three = window[pos]
            pos += 1
            if three in (0xF0, 0xF1) and repne and not rep:
                # CRC32 (F2 0F38 F0/F1): the destination is always
                # r32, or r64 with REX.W; cc carries the source width
                # (F0 byte, F1 16/32/64 by 66/REX.W).
                reg, rm = modrm()
                if three == 0xF0 and opsize:
                    raise EvidenceError("crc32 byte form with 66 at %#x" % va)
                if three == 0xF0 and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                    raise EvidenceError("high byte register at %#x" % va)
                return finish("crc32", ("r", reg), rm,
                              8 if wide else 4,
                              cc=1 if three == 0xF0 else width)
            raise EvidenceError("undecodable 0f38 opcode %#x at %#x" % (three, va))
        if 0x40 <= two <= 0x4F:
            reg, rm = modrm()
            return finish("cmov", ("r", reg), rm, width, cc=two & 15)
        if 0x80 <= two <= 0x8F:
            rel = immediate(4)
            return finish("jcc", cc=two & 15, target=va + pos + rel)
        if 0x90 <= two <= 0x9F:
            _, rm = modrm()
            return finish("set", rm, w=1, cc=two & 15)
        if two == 0xAF:
            reg, rm = modrm()
            return finish("imul2", ("r", reg), rm, width)
        if two == 0xBD:
            reg, rm = modrm()
            return finish("lzcnt" if rep else "bsr", ("r", reg), rm, width)
        if two == 0xA4:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shld", rm, ("r", reg), width, target=value)
        if two == 0xA5:
            reg, rm = modrm()
            return finish("shld", rm, ("r", reg), width)
        if two == 0xAC:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shrdi", rm, ("r", reg), width, target=value)
        if two == 0xAD:
            reg, rm = modrm()
            return finish("shrd", rm, ("r", reg), width)
        if two in (0xB0, 0xB1):
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), 1 if two == 0xB0 else width)
        if two in (0xC0, 0xC1):
            reg, rm = modrm()
            return finish("xadd", rm, ("r", reg), 1 if two == 0xC0 else width)
        if two in (0xB6, 0xB7):
            reg, rm = modrm()
            if two == 0xB6 and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                raise EvidenceError("high byte register at %#x" % va)
            return finish("movzx", ("r", reg), rm, width, cc=1 if two == 0xB6 else 2)
    raise EvidenceError("undecodable opcode %#x at %#x" % (byte, va))


def decode_range(image, start, end):
    """Decode [start, end) linearly; the last instruction must end exactly at end."""
    base = image.offset(start)
    code = image.blob[base:base + (end - start) + 16]

    def read(va, count):
        return code[va - start:va - start + count]

    rows = []
    va = start
    while va < end:
        row = decode(read, va)
        row.data = bytes(read(va, row.size))
        rows.append(row)
        va = row.next
    if va != end:
        raise EvidenceError("decoder overran FDE end at %#x" % end)
    return rows


class Memory:
    def __init__(self, image):
        self.image = image
        self.stack = bytearray(STACK_SIZE)
        self.heap = bytearray(HEAP_SIZE)
        self.stack_base = STACK_TOP - STACK_SIZE
        self.fresh = (bytes([STACK_MARK]) * STACK_SIZE, bytes([STACK_MARK]) * HEAP_SIZE)
        self.statics = {}

    def reset(self, used=HEAP_SIZE):
        """Refill the stack and the first `used` heap bytes; the rest must still be untouched."""
        # Exact heap extent only, checked before mutating either buffer:
        # slice semantics would otherwise refill heap[:-1] for -1, one
        # byte for True, and silently truncate an extent past HEAP_SIZE.
        if type(used) is not int or not 0 <= used <= HEAP_SIZE:
            raise ValueError("used must be an exact int in [0, HEAP_SIZE]")
        self.stack[:] = self.fresh[0]
        self.heap[:used] = memoryview(self.fresh[1])[:used]

    def locate(self, addr, count):
        if self.stack_base <= addr and addr + count <= STACK_TOP:
            return self.stack, addr - self.stack_base
        if HEAP_BASE <= addr and addr + count <= HEAP_BASE + HEAP_SIZE:
            return self.heap, addr - HEAP_BASE
        return None, 0

    def read(self, addr, count):
        return int.from_bytes(self.bytes_at(addr, count), "little")

    def write(self, addr, count, value):
        buffer, at = self.locate(addr, count)
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + count] = (value & MASK.get(count, (1 << (8 * count)) - 1)).to_bytes(count, "little")

    def put_bytes(self, addr, data):
        buffer, at = self.locate(addr, len(data))
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + len(data)] = data

    def bytes_at(self, addr, count):
        buffer, at = self.locate(addr, count)
        if buffer is not None:
            return bytes(buffer[at:at + count])
        if addr in self.statics:
            return self.statics[addr].to_bytes(count, "little")
        try:
            offset = self.image.offset(addr)
        except EvidenceError:
            raise Halt("read outside every mapping: %#x" % addr)
        return bytes(self.image.blob[offset:offset + count])

    def copy(self, dst, src, count):
        self.put_bytes(dst, self.bytes_at(src, count))

class Machine:
    def __init__(self, image, patches=None):
        self.image = image
        self.patches = patches or {}
        self.memory = Memory(image)
        self.cache = {}
        self.calls = {}
        self.real = frozenset()
        self.slots = {}
        self.regs = [0] * 16
        self.xmm = [POISON | POISON << 64] * 16
        self.cf = self.zf = self.sf = self.of = self.pf = False
        self.seen = set()
        self.steps = 0
        self.keep_rdx = False
        self.step_limit = STEP_LIMIT
        self.xmm_result = None

    def read_code(self, va, count):
        offset = self.image.offset(va)
        data = bytearray(self.image.blob[offset:offset + count])
        for index in range(count):
            if va + index in self.patches:
                data[index] = self.patches[va + index]
        return data

    def address(self, operand):
        _, base, index, scale, disp, _ = operand
        value = disp
        if base is not None:
            value += self.regs[base]
        if index is not None:
            value += self.regs[index] * scale
        return value & MASK[8]

    def get(self, operand, width):
        kind = operand[0]
        if kind == "r":
            return self.regs[operand[1]] & MASK[width]
        if kind == "i":
            return operand[1] & MASK[width]
        return self.memory.read(self.address(operand), width)

    def put(self, operand, width, value):
        value &= MASK[width]
        if operand[0] == "r":
            reg = operand[1]
            if width >= 4:
                self.regs[reg] = value
            else:
                self.regs[reg] = (self.regs[reg] & ~MASK[width]) | value
        else:
            self.memory.write(self.address(operand), width, value)

    def condition(self, code):
        if code in (10, 11) and self.pf is None:
            raise Halt("parity flag read after an instruction that leaves PF undefined")
        result = {
            0: self.of, 1: self.cf, 2: self.zf, 3: self.cf or self.zf, 4: self.sf,
            5: self.pf, 6: self.sf != self.of, 7: self.zf or self.sf != self.of,
        }[code >> 1]
        return bool(result) != bool(code & 1)

    def set_logic(self, result, width):
        self.cf = self.of = False
        self.zf = result & MASK[width] == 0
        self.sf = bool(result & SIGN[width])
        self.pf = bin(result & 0xFF).count("1") % 2 == 0

    def add_sub(self, left, right, carry, width, subtract):
        mask = MASK[width]
        if subtract:
            result = (left - right - carry) & mask
            self.cf = left < right + carry
            self.of = bool((left ^ right) & (left ^ result) & SIGN[width])
        else:
            total = left + right + carry
            result = total & mask
            self.cf = total > mask
            self.of = bool(~(left ^ right) & (left ^ result) & SIGN[width])
        self.zf = result == 0
        self.sf = bool(result & SIGN[width])
        self.pf = bin(result & 0xFF).count("1") % 2 == 0
        return result

    def push(self, value, width=8):
        self.regs[RSP] -= width
        self.memory.write(self.regs[RSP], width, value)

    def pop(self, width=8):
        value = self.memory.read(self.regs[RSP], width)
        self.regs[RSP] += width
        return value

    def stub(self, hook):
        self.keep_rdx = False
        hook(self)
        for reg in VOLATILE:
            self.regs[reg] = POISON
        if not self.keep_rdx:
            self.regs[RDX] = POISON
        self.xmm = [POISON | POISON << 64] * 16

    def run(self, entry, args):
        self.regs = [POISON] * 16
        for reg in CALLEE_SAVED:
            self.regs[reg] = 0x1111111111111100 + reg
        for reg, value in args.items():
            self.regs[reg] = value
        self.regs[RSP] = STACK_TOP - 0x100
        self.push(RETURN_SENTINEL)
        saved = {reg: self.regs[reg] for reg in CALLEE_SAVED}
        top = self.regs[RSP]
        pc = entry
        limit = self.step_limit
        cache = self.cache
        while pc != RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = cache.get(pc)
            if row is None:
                row = decode(self.read_code, pc)
                cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(row)
        if self.regs[RSP] != top + 8:
            raise Halt("unbalanced stack")
        for reg, value in saved.items():
            if self.regs[reg] != value:
                raise Halt("callee-saved register changed")
        return self.regs[RAX]

    def step(self, row):
        op = row.op
        if op in ("mul", "imul1", "imul2", "imul3", "div", "idiv"):
            self.pf = None  # PF is undefined after mul/imul/div; jp/jnp must not read a stale value
        width = row.width
        if op == "mov":
            self.put(row.a, width, self.get(row.b, width))
        elif op == "jcc":
            return row.target if self.condition(row.cc) else row.next
        elif op == "lea":
            self.put(row.a, width, self.address(row.b))
        elif op == "push":
            self.push(self.regs[row.a[1]], width)
        elif op == "pop":
            self.put(row.a, width, self.pop(width))
        elif op in ("add", "adc", "sub", "sbb", "cmp"):
            carry = int(self.cf) if op in ("adc", "sbb") else 0
            result = self.add_sub(self.get(row.a, width), self.get(row.b, width), carry, width, op not in ("add", "adc"))
            if op != "cmp":
                self.put(row.a, width, result)
        elif op in ("and", "or", "xor", "test"):
            left, right = self.get(row.a, width), self.get(row.b, width)
            result = left & right if op in ("and", "test") else left | right if op == "or" else left ^ right
            self.set_logic(result, width)
            if op != "test":
                self.put(row.a, width, result)
        elif op == "call":
            self.push(row.next)
            if row.target in self.real:
                return row.target
            hook = self.calls.get(row.target)
            if not hook:
                raise Halt("unmodelled call to %#x at %#x" % (row.target, row.va))
            self.stub(hook)
            return self.pop()
        elif op == "jmp":
            return row.target
        elif op == "jmpi":
            target = self.get(row.a, 8)
            hook = self.slots.get(target)
            if hook:
                self.stub(hook)
                return self.pop()
            return target
        elif op == "pushm":
            self.push(self.get(row.a, 8))
        elif op == "pushi":
            self.push(row.a[1] & MASK[8])
        elif op in ("btsr", "btr", "btc"):
            raw = self.get(row.b, width)
            if row.a[0] == "m" and row.b[0] == "r":
                # Register index into a memory destination is a signed
                # bit offset from the base address, not masked.
                bits = 8 * width
                offset = raw - (1 << bits) if raw & SIGN[width] else raw
                addr = (self.address(row.a) + (offset >> 3)) & MASK[8]
                bit = offset & 7
                byte = self.memory.read(addr, 1)
                self.cf = bool(byte >> bit & 1)
                if op == "btsr":
                    byte |= 1 << bit
                elif op == "btr":
                    byte &= ~(1 << bit)
                else:
                    byte ^= 1 << bit
                self.memory.write(addr, 1, byte)
            else:
                bit = raw & (8 * width - 1)
                value = self.get(row.a, width)
                self.cf = bool(value >> bit & 1)
                if op == "btsr":
                    value |= 1 << bit
                elif op == "btr":
                    value &= ~(1 << bit)
                else:
                    value ^= 1 << bit
                self.put(row.a, width, value)
        elif op == "bt":
            index = row.b[1] if row.b[0] == "i" else self.get(row.b, width)
            self.cf = bool(self.get(row.a, width) >> (index & (8 * width - 1)) & 1)
        elif op == "calli":
            target = self.get(row.a, 8)
            if target in self.real:
                self.push(row.next)
                return target
            hook = self.slots.get(target)
            if not hook:
                raise Halt("unmodelled indirect call at %#x" % row.va)
            self.xmm_result = None
            self.stub(hook)
            if self.xmm_result is not None:
                self.xmm[0] = self.xmm_result
        elif op == "ret":
            return self.pop()
        elif op == "crc32":
            # Reflected Castagnoli polynomial; source bytes feed low
            # first. Flags are not affected. The 32-bit result zero-
            # extends into an r64 destination.
            crc = self.get(row.a, 4)
            source = self.get(row.b, row.cc)
            for index in range(row.cc):
                crc ^= source >> (8 * index) & 0xFF
                for _ in range(8):
                    crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
            self.put(row.a, width, crc)
        elif op in ("paddw", "psubw", "psubd"):
            size = {"paddw": 2, "psubw": 2, "psubd": 4}[op]
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            if op == "paddw":
                self.xmm[row.a[1]] = sum(((((left >> shift) & MASK[size]) + ((right >> shift) & MASK[size])) & MASK[size]) << shift
                                         for shift in range(0, 128, 8 * size))
            else:
                self.xmm[row.a[1]] = sum(((((left >> shift) & MASK[size]) - ((right >> shift) & MASK[size])) & MASK[size]) << shift
                                         for shift in range(0, 128, 8 * size))
        elif op == "movzx":
            self.put(row.a, width, self.get(row.b, row.cc))
        elif op == "set":
            self.put(row.a, 1, int(self.condition(row.cc)))
        elif op == "cmov":
            value = self.get(row.b, width)
            self.put(row.a, width, value if self.condition(row.cc) else self.get(row.a, width))
        elif op in ("inc", "dec"):
            carry = self.cf
            value = self.add_sub(self.get(row.a, width), 1, 0, width, op == "dec")
            self.cf = carry
            self.put(row.a, width, value)
        elif op == "neg":
            value = self.add_sub(0, self.get(row.a, width), 0, width, True)
            self.put(row.a, width, value)
        elif op == "not":
            self.put(row.a, width, ~self.get(row.a, width))
        elif op == "mul":
            if width == 1:
                # Byte mul is AX = AL * src; RDX plays no part.
                product = (self.regs[RAX] & MASK[1]) * self.get(row.a, 1)
                self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | product
                self.cf = self.of = product > MASK[1]
            else:
                product = (self.regs[RAX] & MASK[width]) * self.get(row.a, width)
                self.put(("r", RAX), width, product)
                self.put(("r", RDX), width, product >> (8 * width))
                self.cf = self.of = product >> (8 * width) != 0
        elif op == "imul1":
            bits = 8 * width
            left = self.regs[RAX] & MASK[width]
            right = self.get(row.a, width)
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            if width == 1:
                # Byte imul is AX = AL * src; RDX plays no part.
                self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | (product & MASK[2])
            else:
                self.put(("r", RAX), width, product)
                self.put(("r", RDX), width, product >> bits)
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
        elif op == "imul3":
            bits = 8 * width
            left, right = self.get(row.b, width), row.target & MASK[width]
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op in ("rol", "ror", "rcl", "rcr"):
            count = (self.regs[RCX] if row.b[0] == "r" else row.b[1]) & (63 if width == 8 else 31)
            value = self.get(row.a, width)
            bits = 8 * width
            if op in ("rol", "ror"):
                rotate = count % bits
                if op == "rol":
                    result = (value << rotate | value >> (bits - rotate)) & MASK[width] if rotate else value
                else:
                    result = (value >> rotate | value << (bits - rotate)) & MASK[width] if rotate else value
                new_cf = bool(result & 1) if op == "rol" else bool(result & SIGN[width])
            else:
                period = bits + 1
                rotate = count % period
                combined = value | (int(self.cf) << bits)
                if rotate:
                    if op == "rcl":
                        combined = (combined << rotate | combined >> (period - rotate)) & ((1 << period) - 1)
                    else:
                        combined = (combined >> rotate | combined << (period - rotate)) & ((1 << period) - 1)
                result = combined & MASK[width]
                new_cf = bool(combined >> bits & 1)
            if count:
                # CF is the last bit rotated; OF is defined for count 1.
                # SF/ZF/PF are not affected by rotates.
                self.cf = new_cf
                if count == 1:
                    if op in ("rol", "rcl"):
                        self.of = bool(result & SIGN[width]) != self.cf
                    else:
                        self.of = bool(result & SIGN[width]) != bool(result & (SIGN[width] >> 1))
            self.put(row.a, width, result)
        elif op in ("shl", "shr", "sar"):
            count = (self.regs[RCX] if row.b[0] == "r" else row.b[1]) & (63 if width == 8 else 31)
            value = self.get(row.a, width)
            if op == "shl":
                result = value << count
            elif op == "shr":
                result = value >> count
            else:
                result = (value - (1 << (8 * width)) if value & SIGN[width] else value) >> count
            if count:
                bits = 8 * width
                self.set_logic(result, width)
                if op == "shl":
                    self.cf = bool(value >> (bits - count) & 1) if count <= bits else False
                elif count <= bits:
                    self.cf = bool(value >> (count - 1) & 1)
                else:
                    self.cf = op == "sar" and bool(value & SIGN[width])
                if count == 1:
                    if op == "shl":
                        self.of = bool(result & SIGN[width]) != self.cf
                    elif op == "shr":
                        self.of = bool(value & SIGN[width])
                    else:
                        self.of = False
            self.put(row.a, width, result)
        elif op == "movx":
            if row.a[0] == "x":
                self.xmm[row.a[1]] = self.vector(row.b)
            elif row.b[0] == "x":
                self.memory.write(self.address(row.a), 16, self.xmm[row.b[1]])
            else:
                raise Halt("unmodelled vector move")
        elif op == "xorps":
            self.xmm[row.a[1]] ^= self.vector(row.b)
        elif op == "int3":
            raise Halt("int3 at %#x" % row.va)
        elif op == "cbw":
            self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | ((((self.regs[RAX] & 0xFF) ^ 0x80) - 0x80) & MASK[2])
        elif op == "cwde":
            self.regs[RAX] = (self.regs[RAX] & MASK[2]) | (MASK[4] ^ MASK[2] if self.regs[RAX] & SIGN[2] else 0)
        elif op in ("clc", "stc", "cmc"):
            self.cf = (not self.cf) if op == "cmc" else op == "stc"
        elif op == "cdqe":
            self.regs[RAX] = (self.regs[RAX] & MASK[4]) | (MASK[8] ^ MASK[4] if self.regs[RAX] & SIGN[4] else 0)
        elif op == "cwd":
            self.regs[RDX] = (self.regs[RDX] & ~MASK[2]) | (MASK[2] if self.regs[RAX] & SIGN[2] else 0)
        elif op == "cdq":
            self.regs[RDX] = MASK[4] if self.regs[RAX] & SIGN[4] else 0
        elif op == "cqo":
            self.regs[RDX] = MASK[8] if self.regs[RAX] & SIGN[8] else 0
        elif op == "imul2":
            bits = 8 * width
            left, right = self.get(row.a, width), self.get(row.b, width)
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op in ("nop", "lfence", "mfence", "sfence",
                    "prefetchnta", "prefetcht0",
                    "prefetcht1", "prefetcht2"):
            pass
        elif op == "bsf":
            # BSF defines ZF (set iff the source is zero); a zero source
            # leaves the destination unchanged, mirroring BSR in these tools.
            source = self.get(row.b, width)
            self.zf = source == 0
            if source:
                self.put(row.a, width, (source & -source).bit_length() - 1)
        elif op == "cmpxchg":
            current = self.get(row.a, width)
            wanted = self.regs[RAX] & MASK[width]
            self.add_sub(wanted, current, 0, width, True)
            if wanted == current:
                self.put(row.a, width, self.get(row.b, width))
            else:
                self.put(("r", RAX), width, current)
        elif op == "xadd":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, self.add_sub(first, second, 0, width, False))
            # An aliased register keeps the sum. For memory, use its address before updating the register.
            if row.a != row.b:
                self.put(row.b, width, first)
        elif op == "xchg":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, second)
            self.put(row.b, width, first)
        elif op == "bswap":
            self.put(row.a, width, int.from_bytes(self.get(row.a, width).to_bytes(width, "little"), "big"))
        elif op == "bsr":
            # BSR defines ZF (set iff the source is zero); a zero source
            # leaves the destination unchanged, as in the sibling tools.
            source = self.get(row.b, width)
            self.zf = source == 0
            if source:
                self.put(row.a, width, source.bit_length() - 1)
        elif op == "lzcnt":
            source = self.get(row.b, width)
            count = 8 * width - source.bit_length()
            self.cf = source == 0
            self.zf = count == 0
            self.put(row.a, width, count)
        elif op in ("shld", "shrd", "shrdi"):
            bits = 8 * width
            count = (row.target if row.target is not None else self.regs[RCX]) & (63 if width == 8 else 31)
            if count:
                high, low = self.get(row.a, width), self.get(row.b, width)
                if op == "shld":
                    pair = high << bits | low
                    value = pair << count >> bits & MASK[width]
                    self.cf = bool(pair >> (2 * bits - count) & 1) if count <= 2 * bits else False
                else:
                    pair = low << bits | high
                    value = pair >> count & MASK[width]
                    self.cf = bool(pair >> (count - 1) & 1) if count <= 2 * bits else False
                self.put(row.a, width, value)
                self.zf = value == 0
                self.sf = bool(value & SIGN[width])
                self.pf = bin(value & 0xFF).count("1") % 2 == 0
                if count == 1:
                    self.of = bool(high & SIGN[width]) != bool(value & SIGN[width])
            else:  # a zero count still clears the upper half of a 32-bit register
                self.put(row.a, width, self.get(row.a, width))
        elif op == "div":
            divisor = self.get(row.a, width)
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            if width == 1:
                # Byte div is AL = AX / src, AH = AX % src; RDX untouched.
                dividend = self.regs[RAX] & MASK[2]
            else:
                dividend = (self.regs[RDX] & MASK[width]) << (8 * width) | (self.regs[RAX] & MASK[width])
            quotient, remainder = divmod(dividend, divisor)
            if quotient > MASK[width]:
                raise Halt("division overflow at %#x" % row.va)
            if width == 1:
                self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | (remainder << 8) | quotient
            else:
                self.put(("r", RAX), width, quotient)
                self.put(("r", RDX), width, remainder)
        elif op == "idiv":
            divisor = self.get(row.a, width)
            divisor -= (divisor >> (8 * width - 1)) << (8 * width)
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            if width == 1:
                # Byte idiv is AL = AX / src, AH = AX % src; RDX untouched.
                dividend = self.regs[RAX] & MASK[2]
                dividend -= (dividend >> 15) << 16
            else:
                dividend = (self.regs[RDX] & MASK[width]) << (8 * width) | (self.regs[RAX] & MASK[width])
                dividend -= (dividend >> (16 * width - 1)) << (16 * width)
            quotient = abs(dividend) // abs(divisor)
            if (dividend < 0) != (divisor < 0):
                quotient = -quotient
            remainder = dividend - quotient * divisor
            if not -SIGN[width] <= quotient < SIGN[width]:
                raise Halt("division overflow at %#x" % row.va)
            if width == 1:
                self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | ((remainder & MASK[1]) << 8) | (quotient & MASK[1])
            else:
                self.put(("r", RAX), width, quotient)
                self.put(("r", RDX), width, remainder)
        elif op == "movsxd":
            if width == 8:
                value = self.get(row.b, 4)
                self.put(row.a, 8, value - (1 << 32) if value & SIGN[4] else value)
            else:
                self.put(row.a, width, self.get(row.b, width))
        else:
            self.step_vector(row, op)
        return row.next

    def low(self, operand):
        if operand[0] == "x":
            return self.xmm[operand[1]] & MASK[8]
        return self.memory.read(self.address(operand), 8)

    def set_low(self, register, bits):
        self.xmm[register] = (self.xmm[register] & ~MASK[8]) | bits

    def step_vector(self, row, op):
        if op == "movss":
            if row.a[0] == "x":
                if row.b[0] == "x":
                    self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | (self.xmm[row.b[1]] & MASK[4])
                else:
                    self.xmm[row.a[1]] = self.memory.read(self.address(row.b), 4)
            else:
                self.memory.write(self.address(row.a), 4, self.xmm[row.b[1]] & MASK[4])
            return
        if op == "movsd":
            if row.a[0] == "x":
                if row.b[0] == "x":
                    self.set_low(row.a[1], self.low(row.b))
                else:
                    self.xmm[row.a[1]] = self.low(row.b)
            else:
                self.memory.write(self.address(row.a), 8, self.xmm[row.b[1]] & MASK[8])
        elif op == "movq":
            if row.a[0] == "x":
                self.xmm[row.a[1]] = self.low(row.b) if row.b[0] != "r" else self.get(row.b, 8)
            else:
                self.put(row.a, 8, self.xmm[row.b[1]] & MASK[8])
        elif op in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd"):
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            if op == "addsd":
                result = left + right
            elif op == "divsd":
                result = fdiv(left, right)
            elif op == "subsd":
                result = left - right
            elif op == "mulsd":
                result = left * right
            elif op == "minsd":
                result = left if left < right else right
            else:
                result = left if left > right else right
            self.set_low(row.a[1], to_bits(result))
        elif op in ("addss", "subss", "mulss", "divss", "minss", "maxss"):
            # Scalar single precision: only the low dword of the
            # destination changes; bits 127:32 are preserved.
            def f32(bits):
                return struct.unpack("<f", struct.pack("<I", bits & MASK[4]))[0]
            src = self.xmm[row.b[1]] & MASK[4] if row.b[0] == "x" else self.memory.read(self.address(row.b), 4)
            left_bits = self.xmm[row.a[1]] & MASK[4]
            nan_bits = None
            for bits in (left_bits, src):
                if (bits >> 23) & 0xFF == 0xFF and bits & ((1 << 23) - 1):
                    nan_bits = bits | (1 << 22)
                    break
            if nan_bits is not None and op not in ("minss", "maxss"):
                result_bits = nan_bits
            elif op in ("minss", "maxss"):
                # The second operand is returned unchanged unless the first one wins, also for a NaN or two zeros.
                left, right = f32(left_bits), f32(src)
                result_bits = left_bits if (left < right if op == "minss" else left > right) else src
            else:
                left, right = f32(left_bits), f32(src)
                if op == "addss":
                    result = left + right
                elif op == "subss":
                    result = left - right
                elif op == "mulss":
                    result = left * right
                elif op == "divss":
                    result = left / right if right else math.copysign(math.inf, left) * math.copysign(1.0, right) if left == left and left else math.nan
                if result != result:
                    result_bits = 0xFFC00000
                else:
                    try:
                        result_bits = struct.unpack("<I", struct.pack("<f", result))[0]
                    except OverflowError:
                        result_bits = 0xFF800000 if result < 0 else 0x7F800000
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | result_bits
        elif op in ("sqrtsd", "sqrtss", "sqrtpd", "sqrtps"):
            # Square roots: scalar forms change only the low lane and
            # preserve the rest of the destination; packed forms work
            # lane by lane. A negative operand gives the indefinite
            # QNaN and a signalling NaN is quieted, per Intel SDM.
            def sqrt_lane(bits, size):
                if size == 8:
                    value = to_float(bits)
                    if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1):
                        return bits | (1 << 51)
                    if value < 0:
                        return 0xFFF8000000000000
                    return to_bits(math.sqrt(value))
                value = struct.unpack("<f", struct.pack("<I", bits & MASK[4]))[0]
                if (bits >> 23) & 0xFF == 0xFF and bits & ((1 << 23) - 1):
                    return bits | (1 << 22)
                if value < 0:
                    return 0xFFC00000
                return struct.unpack("<I", struct.pack("<f", math.sqrt(value)))[0]
            if op == "sqrtsd":
                self.set_low(row.a[1], sqrt_lane(self.low(row.b), 8))
            elif op == "sqrtss":
                src = self.xmm[row.b[1]] & MASK[4] if row.b[0] == "x" else self.memory.read(self.address(row.b), 4)
                self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | sqrt_lane(src, 4)
            elif op == "sqrtpd":
                src = self.vector(row.b)
                self.xmm[row.a[1]] = sqrt_lane(src & MASK[8], 8) | sqrt_lane(src >> 64, 8) << 64
            else:
                src = self.vector(row.b)
                self.xmm[row.a[1]] = sum(sqrt_lane((src >> (32 * lane)) & MASK[4], 4) << (32 * lane) for lane in range(4))
        elif op in ("cvtss2sd", "cvtsd2ss", "cvtpd2ps", "cvtps2pd"):
            # Precision conversions: scalar forms change only the low
            # lane and preserve the rest of the destination; cvtpd2ps
            # zeroes bits 127:64. NaN payloads are carried across and
            # signalling NaNs quieted, per Intel SDM.
            def widen(bits):
                if (bits >> 23) & 0xFF == 0xFF and bits & ((1 << 23) - 1):
                    return ((bits >> 31) << 63) | (0x7FF << 52) | ((bits & ((1 << 23) - 1)) << 29) | (1 << 51)
                return to_bits(struct.unpack("<f", struct.pack("<I", bits & MASK[4]))[0])
            def narrow(bits):
                if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1):
                    return ((bits >> 63) << 31) | (0xFF << 23) | ((bits >> 29) & ((1 << 23) - 1)) | (1 << 22)
                try:
                    return struct.unpack("<I", struct.pack("<f", to_float(bits)))[0]
                except OverflowError:
                    return 0xFF800000 if bits >> 63 else 0x7F800000
            if op == "cvtss2sd":
                src = self.xmm[row.b[1]] & MASK[4] if row.b[0] == "x" else self.memory.read(self.address(row.b), 4)
                self.set_low(row.a[1], widen(src))
            elif op == "cvtsd2ss":
                self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | narrow(self.low(row.b))
            elif op == "cvtpd2ps":
                src = self.vector(row.b)
                self.xmm[row.a[1]] = narrow(src & MASK[8]) | narrow(src >> 64) << 32
            else:
                src = self.low(row.b)
                self.xmm[row.a[1]] = widen(src & MASK[4]) | widen((src >> 32) & MASK[4]) << 64
        elif op in ("ucomisd", "comisd", "ucomiss", "comiss"):
            # Scalar compares set EFLAGS like an unsigned compare
            # (Intel SDM): unordered ZF=PF=CF=1, greater all clear,
            # less CF=1, equal ZF=1; OF, SF and AF are cleared.
            # The single forms read only the low 32 bits of each side.
            if op.endswith("ss"):
                def f32(bits):
                    return struct.unpack("<f", struct.pack(
                        "<I", bits & MASK[4]))[0]
                left = f32(self.xmm[row.a[1]])
                right = f32(self.xmm[row.b[1]] if row.b[0] == "x"
                            else self.memory.read(
                                self.address(row.b), 4))
            else:
                left = to_float(self.low(row.a))
                right = to_float(self.low(row.b))
            unordered = left != left or right != right
            self.of = self.sf = self.af = False
            self.pf = unordered
            self.zf = unordered or left == right
            self.cf = unordered or left < right
        elif op == "cvttsd2si":
            value = to_float(self.low(row.b))
            bound = float(1 << (8 * row.width - 1))
            if value != value or not -bound <= value < bound:
                self.put(row.a, row.width, 1 << (8 * row.width - 1))
            else:
                self.put(row.a, row.width, int(value))
        elif op == "cvtsi2sd":
            value = self.get(row.b, row.width)
            self.set_low(row.a[1], to_bits(float(value - (1 << (8 * row.width)) if value & SIGN[row.width] else value)))
        elif op in ("andps", "andnps", "orps", "unpckhps"):
            # Packed-single logical ops and unpckhps, the no-prefix
            # counterparts of andpd/andnpd/orpd/unpckhpd: bitwise
            # over the full 128 bits, andnps complementing the
            # destination first; unpckhps interleaves the high two
            # single-precision lanes of destination and source.
            right_vec = self.vector(row.b)
            left_vec = self.xmm[row.a[1]]
            if op == "andps":
                self.xmm[row.a[1]] = left_vec & right_vec
            elif op == "andnps":
                self.xmm[row.a[1]] = (~left_vec & ((1 << 128) - 1)) & right_vec
            elif op == "orps":
                self.xmm[row.a[1]] = left_vec | right_vec
            else:
                self.xmm[row.a[1]] = (
                    ((left_vec >> 64) & MASK[4])
                    | ((right_vec >> 64) & MASK[4]) << 32
                    | ((left_vec >> 96) & MASK[4]) << 64
                    | ((right_vec >> 96) & MASK[4]) << 96)
        elif op in ("punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq", "packsswb", "packssdw", "packuswb"):
            # SSE2 high-unpack and pack forms (66 0F 68/69/6A/6D
            # and 66 0F 63/6B/67), the counterparts of the handled
            # punpcklbw/punpckldq/punpcklqdq: unpack interleaves
            # the high lanes of destination and source; pack
            # saturates each signed lane of destination (low half)
            # and source (high half) to the narrower width,
            # signed for packsswb/packssdw, unsigned for packuswb.
            left_vec = self.xmm[row.a[1]]
            right_vec = self.vector(row.b)
            if op in ("punpckhbw", "punpckhwd", "punpckhdq"):
                size = {"punpckhbw": 1, "punpckhwd": 2, "punpckhdq": 4}[op]
                count = 8 // size
                lanes = []
                for index in range(count):
                    shift = 64 + 8 * size * index
                    lanes.append((left_vec >> shift) & MASK[size])
                    lanes.append((right_vec >> shift) & MASK[size])
                self.xmm[row.a[1]] = sum(
                    lane << (8 * size * index)
                    for index, lane in enumerate(lanes))
            elif op == "punpckhqdq":
                self.xmm[row.a[1]] = (left_vec >> 64) | (right_vec >> 64) << 64
            else:
                src_size, dst_size = (4, 2) if op == "packssdw" else (2, 1)
                low = -(1 << (8 * dst_size - 1)) if op != "packuswb" else 0
                high = (1 << (8 * dst_size - 1)) - 1 if op != "packuswb" else 255
                lanes = []
                for value in (left_vec, right_vec):
                    for index in range(16 // src_size):
                        lane = (value >> (8 * src_size * index)) & MASK[src_size]
                        if lane & SIGN[src_size]:
                            lane -= 1 << (8 * src_size)
                        lanes.append(min(high, max(low, lane)) & MASK[dst_size])
                self.xmm[row.a[1]] = sum(
                    lane << (8 * dst_size * index)
                    for index, lane in enumerate(lanes))
        elif op in ("punpcklwd", "pcmpeqw", "pcmpgtb", "pcmpgtw", "pcmpgtd"):
            # SSE2 punpcklwd (66 0F 61), pcmpeqw (66 0F 75) and
            # signed pcmpgtb/w/d (66 0F 64/65/66), counterparts of
            # handled punpcklbw/ldq and pcmpeqb/d: unpack low word
            # lanes interleaved; compares set each lane to all-ones
            # when equal (pcmpeqw) or signed greater (pcmpgt*).
            left_vec = self.xmm[row.a[1]]
            right_vec = self.vector(row.b)
            if op == "punpcklwd":
                self.xmm[row.a[1]] = sum(
                    ((((left_vec >> (16 * i)) & 0xFFFF) |
                      ((right_vec >> (16 * i)) & 0xFFFF) << 16) << (32 * i))
                    for i in range(4))
            else:
                size = {"pcmpeqw": 2, "pcmpgtb": 1, "pcmpgtw": 2,
                         "pcmpgtd": 4}[op]
                bits = 8 * size
                lanes = 0
                for at in range(0, 128, bits):
                    lv = (left_vec >> at) & MASK[size]
                    rv = (right_vec >> at) & MASK[size]
                    if op == "pcmpeqw":
                        hit = lv == rv
                    else:
                        if lv & SIGN[size]:
                            lv -= 1 << bits
                        if rv & SIGN[size]:
                            rv -= 1 << bits
                        hit = lv > rv
                    if hit:
                        lanes |= MASK[size] << at
                self.xmm[row.a[1]] = lanes
        elif op == "andpd":
            self.xmm[row.a[1]] &= self.vector(row.b)
        elif op == "orpd":
            self.xmm[row.a[1]] |= self.vector(row.b)
        elif op == "subpd":
            right = self.vector(row.b)
            left = self.xmm[row.a[1]]
            low = to_float(left & MASK[8]) - to_float(right & MASK[8])
            high = to_float(left >> 64) - to_float(right >> 64)
            self.xmm[row.a[1]] = to_bits(low) | to_bits(high) << 64
        elif op == "unpckhpd":
            self.xmm[row.a[1]] = self.xmm[row.a[1]] >> 64 | (self.vector(row.b) >> 64) << 64
        elif op == "punpckldq":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            self.xmm[row.a[1]] = (left & MASK[4]) | (right & MASK[4]) << 32 | ((left >> 32) & MASK[4]) << 64 | ((right >> 32) & MASK[4]) << 96
        elif op == "movd":
            self.xmm[row.a[1]] = self.get(row.b, 4)
        elif op == "punpcklbw":
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            self.xmm[row.a[1]] = int.from_bytes(bytes(byte for pair in zip(left[:8], right[:8]) for byte in pair), "little")
        elif op == "pshuflw":
            source = self.vector(row.b)
            words = [(source >> (16 * index)) & 0xFFFF for index in range(4)]
            low = sum(words[(row.target >> (2 * index)) & 3] << (16 * index) for index in range(4))
            self.xmm[row.a[1]] = source >> 64 << 64 | low
        elif op == "pshufd":
            source = self.vector(row.b)
            words = [(source >> (32 * index)) & MASK[4] for index in range(4)]
            self.xmm[row.a[1]] = sum(words[(row.target >> (2 * index)) & 3] << (32 * index) for index in range(4))
        elif op in ("pcmpeqb", "pcmpeqd"):
            size = 1 if op == "pcmpeqb" else 4
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            lanes = (b"\xff" * size if left[at:at + size] == right[at:at + size] else bytes(size) for at in range(0, 16, size))
            self.xmm[row.a[1]] = int.from_bytes(b"".join(lanes), "little")
        elif op == "pmovmskb":
            data = self.xmm[row.b[1]].to_bytes(16, "little")
            self.put(row.a, 4, sum((byte >> 7) << index for index, byte in enumerate(data)))
        elif op == "tzcnt":
            source = self.get(row.b, row.width)
            count = (source & -source).bit_length() - 1 if source else row.width * 8
            self.cf = source == 0
            self.zf = count == 0
            self.put(row.a, row.width, count)
        elif op == "punpcklqdq":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | (self.vector(row.b) & MASK[8]) << 64
        elif op == "psrlq":
            value = self.xmm[row.a[1]]
            self.xmm[row.a[1]] = ((value & MASK[8]) >> row.b[1]) | (((value >> 64) >> row.b[1]) << 64)
        elif op in ("addpd", "divpd"):
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            lanes = []
            for shift in (0, 64):
                one, two = to_float((left >> shift) & MASK[8]), to_float((right >> shift) & MASK[8])
                lanes.append(to_bits(one + two if op == "addpd" else fdiv(one, two)))
            self.xmm[row.a[1]] = lanes[0] | lanes[1] << 64
        elif op == "shufpd":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            first = (left >> (64 * (row.target & 1))) & MASK[8]
            second = (right >> (64 * ((row.target >> 1) & 1))) & MASK[8]
            self.xmm[row.a[1]] = first | second << 64
        elif op == "cmppd":
            if row.target != 5:
                raise Halt("unmodelled compare predicate at %#x" % row.va)
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            value = 0
            for shift in (0, 64):
                if not to_float((left >> shift) & MASK[8]) < to_float((right >> shift) & MASK[8]):
                    value |= MASK[8] << shift
            self.xmm[row.a[1]] = value
        elif op == "movmskpd":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, int(bool(value >> 63 & 1)) | int(bool(value >> 127 & 1)) << 1)
        elif op in ("psllw", "psrlw", "psraw"):
            value, lanes = self.xmm[row.a[1]], 0
            for shift in range(0, 128, 16):
                lane = (value >> shift) & 0xFFFF
                if op == "psraw":
                    lane = ((lane - (1 << 16) if lane & 0x8000 else lane) >> row.b[1]) & 0xFFFF
                else:
                    lane = 0 if row.b[1] > 15 else (lane << row.b[1] & 0xFFFF if op == "psllw" else lane >> row.b[1])
                lanes |= lane << shift
            self.xmm[row.a[1]] = lanes
        elif op == "pinsrw":
            shift = 16 * (row.target & 7)
            self.xmm[row.a[1]] = self.xmm[row.a[1]] & ~(0xFFFF << shift) | self.get(row.b, 2) << shift
        elif op == "movhpsout":
            self.put(row.a, 8, self.xmm[row.b[1]] >> 64)
        elif op == "shufps":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            pick = [(left >> (32 * ((row.target >> 0) & 3))) & MASK[4], (left >> (32 * ((row.target >> 2) & 3))) & MASK[4],
                    (right >> (32 * ((row.target >> 4) & 3))) & MASK[4], (right >> (32 * ((row.target >> 6) & 3))) & MASK[4]]
            self.xmm[row.a[1]] = pick[0] | pick[1] << 32 | pick[2] << 64 | pick[3] << 96
        elif op in ("roundps", "roundpd", "roundss", "roundsd", "blendps", "blendpd", "pblendw", "palignr", "pextrb", "pextrw3a", "pextrd", "pextrq", "extractps", "pinsrb", "insertps", "pinsrd", "pinsrq", "dpps", "dppd"):
            # SSE4.1 imm8 forms (66 0F 3A xx): operands are captured
            # before any write so a self-source is exact; flags are
            # untouched. ROUND imm[2] selects MXCSR, which this model
            # does not carry, so it rounds to nearest-even (the MXCSR
            # reset default) in that case.
            imm8 = row.target & 0xFF
            dest = self.xmm[row.a[1]]
            def round_lane(bits, size):
                if size == 8:
                    exp, mant, quiet = (bits >> 52) & 0x7FF, bits & ((1 << 52) - 1), 1 << 51
                    if exp == 0x7FF:
                        return bits | quiet if mant else bits
                    value = to_float(bits)
                else:
                    exp, mant, quiet = (bits >> 23) & 0xFF, bits & ((1 << 23) - 1), 1 << 22
                    if exp == 0xFF:
                        return bits | quiet if mant else bits
                    value = struct.unpack("<f", struct.pack("<I", bits & MASK[4]))[0]
                mode = 0 if imm8 & 4 else imm8 & 3
                if mode == 0:
                    result = float(round(value))
                elif mode == 1:
                    result = float(math.floor(value))
                elif mode == 2:
                    result = float(math.ceil(value))
                else:
                    result = float(math.trunc(value))
                if result == 0:
                    result = math.copysign(0.0, value)
                if size == 8:
                    return to_bits(result)
                return struct.unpack("<I", struct.pack("<f", result))[0]
            if op in ("pextrb", "pextrw3a", "pextrd", "pextrq", "extractps"):
                size = {"pextrb": 1, "pextrw3a": 2, "pextrd": 4, "pextrq": 8, "extractps": 4}[op]
                lane = imm8 & (15 if size == 1 else 7 if size == 2 else 1 if size == 8 else 3)
                value = (dest >> (8 * size * lane)) & MASK[size]
                if row.b[0] == "r":
                    self.regs[row.b[1]] = value
                else:
                    self.memory.write(self.address(row.b), size, value)
            elif op in ("pinsrb", "pinsrd", "pinsrq"):
                size = {"pinsrb": 1, "pinsrd": 4, "pinsrq": 8}[op]
                lane = imm8 & (15 if size == 1 else 3 if size == 4 else 1)
                value = self.get(row.b, size)
                shift = 8 * size * lane
                self.xmm[row.a[1]] = dest & ~(MASK[size] << shift) | value << shift
            elif op == "insertps":
                if row.b[0] == "x":
                    value = (self.xmm[row.b[1]] >> (32 * ((imm8 >> 6) & 3))) & MASK[4]
                else:
                    value = self.memory.read(self.address(row.b), 4)
                lane = (imm8 >> 4) & 3
                result = dest & ~(MASK[4] << (32 * lane)) | value << (32 * lane)
                for index in range(4):
                    if imm8 & (1 << index):
                        result &= ~(MASK[4] << (32 * index))
                self.xmm[row.a[1]] = result
            elif op in ("roundss", "roundsd"):
                size = 4 if op == "roundss" else 8
                if row.b[0] == "x":
                    src = self.xmm[row.b[1]] & MASK[size]
                else:
                    src = self.memory.read(self.address(row.b), size)
                self.xmm[row.a[1]] = dest & ~MASK[size] | round_lane(src, size)
            else:
                src = self.vector(row.b)
                if op in ("roundps", "roundpd"):
                    size = 4 if op == "roundps" else 8
                    self.xmm[row.a[1]] = sum(round_lane((src >> (8 * size * i)) & MASK[size], size) << (8 * size * i) for i in range(16 // size))
                elif op in ("blendps", "blendpd", "pblendw"):
                    size = {"blendps": 4, "blendpd": 8, "pblendw": 2}[op]
                    result = dest
                    for i in range(16 // size):
                        if imm8 & (1 << i):
                            result = result & ~(MASK[size] << (8 * size * i)) | ((src >> (8 * size * i)) & MASK[size]) << (8 * size * i)
                    self.xmm[row.a[1]] = result
                elif op == "palignr":
                    joined = dest << 128 | src
                    self.xmm[row.a[1]] = (joined >> (8 * imm8)) & ((1 << 128) - 1) if imm8 < 32 else 0
                else:  # dpps / dppd
                    size = 4 if op == "dpps" else 8
                    lanes = 16 // size
                    total = 0.0
                    for i in range(lanes):
                        if imm8 & (1 << (4 + i)):
                            if size == 4:
                                one = struct.unpack("<f", struct.pack("<I", (dest >> (32 * i)) & MASK[4]))[0]
                                two = struct.unpack("<f", struct.pack("<I", (src >> (32 * i)) & MASK[4]))[0]
                            else:
                                one = to_float((dest >> (64 * i)) & MASK[8])
                                two = to_float((src >> (64 * i)) & MASK[8])
                            total += one * two
                    result = 0
                    for i in range(lanes):
                        if imm8 & (1 << i):
                            if size == 4:
                                lane_bits = struct.unpack("<I", struct.pack("<f", total))[0]
                            else:
                                lane_bits = to_bits(total)
                            result |= lane_bits << (8 * size * i)
                    self.xmm[row.a[1]] = result
        else:
            raise Halt("unmodelled operation %s at %#x" % (op, row.va))

    def vector(self, operand):
        if operand[0] == "x":
            return self.xmm[operand[1]]
        return int.from_bytes(self.memory.bytes_at(self.address(operand), 16), "little")


def fdiv(left, right):
    if type(left) is not float or type(right) is not float:
        raise ValueError("fdiv requires exact float operands")
    if right == 0:
        if left != left:
            return left + left
        if left == 0:  # the CPU's default NaN is negative
            return -math.nan
        return math.copysign(math.inf, math.copysign(1.0, left) * math.copysign(1.0, right))
    return left / right



RATE = 0x36A0D80
RATE_INT = 0x36A0B30
UTIL_WORD = 0x36A08B0
UTIL_F64 = 0x36A09F0
TARGETS = (UTIL_WORD, UTIL_F64, RATE_INT, RATE)
NAMES = {RATE: "rate_f64", RATE_INT: "rate_e10", UTIL_WORD: "utilization_e10", UTIL_F64: "utilization_f64"}

SLOT_DIV = 0x64DFAF8
SLOT_RATE = 0x64E7198
SLOT_UTIL_F64 = 0x64E8D50
CALLER = 0x38E64B0
MARK_BASE = 0x7700000000

E14 = 10 ** 14
E10 = 10 ** 10
TOP = MASK[8]
TOP128 = (1 << 128) - 1
GUARD = E14 << 64
EDGE_LEFT = 3 * 13 * 7021362262547
EDGE_RIGHT = 2039 * 1058093 * 3122429689
MUL_RATE = 0xDBE6FECEBDEDD5BF
SHIFT_RATE = 97
MUL_UTIL = 0x6DF37F675EF7
SHIFT_UTIL = 80

OUT = HEAP_BASE + 0x200
OUT_SIZE = 0x60
REC = HEAP_BASE + 0x1000
USED = 0x2000
REC_SIZE = 0xB0

# Rule-list switches. Each one names a plausible but wrong reading; a run of the bytes must refuse every one.
VARIANTS = (
    "old94", "floor_total", "no_cap", "ge_kink", "ceil_low", "e10_rate", "util_e10", "f64_scale", "err_swap", "no_high_q",
    "no_a_zero", "top_below_off", "guard_off", "add_wrap", "supply_high_off", "low_arm_top",
)



_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with AttributeError -- in several paths only after
    # earlier state had already moved -- instead of the
    # ValueError every other malformed state gets. Preflight
    # before any state moves.
    for name in names:
        if getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


def _require_record(rec):
    # The record is the exact dict record() builds: a missing
    # field used to KeyError only after divide requests had
    # been logged (spec_run) or record bytes written (put_rec),
    # and a foreign key hid beside the modelled record.
    if type(rec) is not dict or set(rec) != {"a", "ia", "b", "ib", "mn", "mx", "kr", "k", "ltv", "px", "bal"}:
        raise ValueError("record must carry exactly the modelled fields")


class Case:
    __slots__ = ("name", "kind", "rec", "faults")

    def __init__(self, name, kind, rec=None, faults=None):
        self.name, self.kind, self.rec, self.faults = name, kind, rec, faults or {}


def record(a=0, ia=E14, b=0, ib=E14, mn=0, mx=E14, kr=5 * 10 ** 12, k=8 * 10 ** 13, ltv=None, px=0, bal=0):
    return dict(a=a, ia=ia, b=b, ib=ib, mn=mn, mx=mx, kr=kr, k=k, ltv=ltv, px=px, bal=bal)


class Div:
    """The model's 128 bit divide: logs every request and answers an injected quotient when a case asks."""

    def __init__(self, faults):
        self.log, self.faults = [], faults

    def __call__(self, num, den):
        _require_fields(self, "log", "faults")
        if type(self.log) is not list or type(self.faults) is not dict:
            raise ValueError("div state must be the exact log list and faults dict")
        index = len(self.log)
        self.log.append((num, den))
        if index in self.faults:
            return self.faults[index]
        return num // den


def low(value):
    if type(value) is not int or not 0 <= value <= TOP128:
        raise ValueError("low requires an exact int 128-bit word")
    return value & TOP


def high(value):
    if type(value) is not int or not 0 <= value <= TOP128:
        raise ValueError("high requires an exact int 128-bit word")
    return value >> 64


def ceil_total(a, ia, div, m):
    if type(a) is not int or type(ia) is not int or type(m) is not frozenset or not callable(div):
        raise ValueError("ceil_total requires exact int words, a callable div and a frozenset variant set")
    product = a * ia
    q = div(product, E14)
    rem = (product - q * E14) & TOP128
    if "floor_total" in m:
        return q & TOP128
    return (q + (1 if rem else 0)) & TOP128


def total_error(rec, total, m):
    """The borrowed side's refusal: 3 when the ceil needs a high word, 2 when no shares carry a debt."""
    if high(total):
        return 3
    if rec["a"] == 0 and low(total) and "no_a_zero" not in m:
        return 2
    return None


def supply_of(rec, div, m):
    """Returns (supplied, product_too_big). The #115 bodies always divide; the #94 rule list skipped it when the product was too big."""
    product = rec["b"] * rec["ib"]
    too_big = high(product) > E14 - 1
    if "old94" in m and too_big:
        return None, True
    return div(product, E14), too_big


def ratio_or_zero(rec, div, m=frozenset()):
    total = ceil_total(rec["a"], rec["ia"], div, m)
    supplied, too_big = supply_of(rec, div, m)
    if too_big or total_error(rec, total, m):
        return 0
    zero = (supplied == 0) if "supply_high_off" in m else (low(supplied) == 0)
    if zero:
        return 0
    if "old94" in m and rec["b"] == 0:
        return 0
    q = div(low(total) * E14, supplied)
    if high(q) and "no_high_q" not in m:
        return 0
    cap = low(q) if "no_cap" in m else min(low(q), E14)
    return cap


def curve(rec, u, div, m=frozenset()):
    bend, k = rec["kr"], rec["k"]
    if u == k and "ge_kink" not in m:
        return bend
    if u >= k if "ge_kink" in m else u > k:
        top = rec["mx"]
        if "low_arm_top" in m:
            return top
        if k > E14 - 1:
            return top
        f = div(((u - k) & TOP) * E14, E14 - k)
        if (top < bend and "top_below_off" not in m) or high(f):
            return top
        product = low(f) * ((top - bend) & TOP)
        if product >= GUARD and "guard_off" not in m:
            return top
        q = div(product, E14)
        if "ceil_low" in m and product % E14:
            q += 1
        value = low(q) + bend
        if value > TOP:
            return value & TOP if "add_wrap" in m else top
        return value
    floor_rate = rec["mn"]
    f = div(u * E14, k)
    if (bend < floor_rate and "top_below_off" not in m) or high(f):
        return bend
    product = low(f) * ((bend - floor_rate) & TOP)
    if product >= GUARD and "guard_off" not in m:
        return bend
    q = div(product, E14)
    if "ceil_low" in m and product % E14:
        q += 1
    value = low(q) + floor_rate
    if value > TOP:
        return value & TOP if "add_wrap" in m else bend
    return value


def util_result(rec, div, m=frozenset()):
    total = ceil_total(rec["a"], rec["ia"], div, m)
    err = total_error(rec, total, m)
    supplied, too_big = supply_of(rec, div, m)
    three, two = (2, 3) if "err_swap" in m else (3, 2)
    if err:
        err = three if err == 3 else two
    if too_big:
        return (1, err or three)
    if "old94" in m and rec["b"] == 0 and low(supplied):
        return (1, err or two)
    if err:
        return (1, err)
    if (supplied == 0) if "supply_high_off" in m else (low(supplied) == 0):
        return (0, 0)
    q = div(low(total) * E14, supplied)
    if high(q) and "no_high_q" not in m:
        return (1, three)
    return (0, low(q) if "no_cap" in m else min(low(q), E14))


def result_bytes(base, outcome, word, m=frozenset()):
    data = bytearray(base)
    if outcome[0]:
        data[0], data[1] = 1, outcome[1]
    else:
        data[0] = 0
        scale = 10 ** 9 if "util_e10" in m else E10
        value = outcome[1] // scale if word else to_bits(float(outcome[1]) / (1e13 if "f64_scale" in m else 1e14))
        data[8:16] = struct.pack("<Q", value & TOP)
    return bytes(data)


def spec_run(case, before, m=frozenset()):
    _require_fields(case, *type(case).__slots__)
    _require_record(case.rec)
    if type(case.faults) is not dict:
        raise ValueError("case faults must be an exact dict")
    base = before[OUT - HEAP_BASE:OUT - HEAP_BASE + OUT_SIZE]
    div = Div(case.faults)
    if case.kind == RATE:
        word = curve(case.rec, ratio_or_zero(case.rec, div, m), div, m)
        return ("xmm", to_bits(float(word) / (1e13 if "f64_scale" in m else 1e14)), div.log, ())
    if case.kind == RATE_INT:
        word = curve(case.rec, ratio_or_zero(case.rec, div, m), div, m)
        return ("rax", word // (10 ** 9 if "e10_rate" in m else E10), div.log, ())
    return ("out", result_bytes(base, util_result(case.rec, div, m), case.kind == UTIL_WORD, m), div.log, ())


class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        machine = Machine(image, patches)
        self.machine = machine
        statics = machine.memory.statics
        statics[SLOT_DIV] = MARK_BASE + SLOT_DIV
        machine.slots[MARK_BASE + SLOT_DIV] = self.on_div
        self.case = None
        self.log = []

    def expect(self, condition, text):
        # A non-bool condition (1, 'false') passed as a checked fact,
        # and a non-str text crashed the Halt concatenation unclearly.
        if type(condition) is not bool or type(text) is not str:
            raise ValueError('expect requires exact bool condition and str text')
        if not condition:
            raise Halt("stub check failed: " + text)

    def on_div(self, machine):
        _require_fields(self, "log", "case")
        _require_fields(self.case, "faults")
        if type(self.log) is not list or type(self.case.faults) is not dict:
            raise ValueError("harness div state must be the exact log list and faults dict")
        regs = machine.regs
        num, den = regs[RDI] | regs[RSI] << 64, regs[RDX] | regs[RCX] << 64
        index = len(self.log)
        self.log.append((num, den))
        if index in self.case.faults:
            q = self.case.faults[index]
        else:
            self.expect(den != 0, "divide by zero")
            q = num // den
        regs[RAX], regs[RDX] = low(q), high(q)
        machine.keep_rdx = True

    def put_rec(self, at, rec):
        _require_fields(self, "machine")
        _require_record(rec)
        memory = self.machine.memory
        memory.put_bytes(at, bytes((0x31 + 7 * index) & 0xFF for index in range(REC_SIZE)))
        tag = 2 if rec["ltv"] is None else 1
        for offset, value in ((0, tag), (8, rec["ltv"] or 0), (0x10, rec["px"]), (0x18, rec["bal"]), (0x40, rec["a"]), (0x58, rec["ia"]), (0x60, rec["b"]), (0x78, rec["ib"]),
                              (0x80, rec["mn"]), (0x88, rec["mx"]), (0x90, rec["kr"]), (0x98, rec["k"])):
            memory.write(at + offset, 8, value)

    def fresh(self, case):
        _require_fields(self, "machine")
        _require_fields(case, *type(case).__slots__)
        _require_record(case.rec)
        machine = self.machine
        memory = machine.memory
        memory.reset(USED)
        machine.xmm = [POISON | POISON << 64] * 16
        memory.put_bytes(HEAP_BASE, bytes(((index * 13) ^ (index >> 8)) & 0xFF or 1 for index in range(0x1000)))
        memory.put_bytes(OUT, bytes((0x60 + index) & 0xFF for index in range(OUT_SIZE)))
        self.case, self.log = case, []
        self.put_rec(REC, case.rec)
        return bytes(memory.heap[:USED])

    def run(self, case):
        _require_fields(case, *type(case).__slots__)
        before = self.fresh(case)
        machine = self.machine
        args = {RATE: {RDI: REC}, RATE_INT: {RDI: REC}, UTIL_WORD: {RDI: OUT, RSI: REC}, UTIL_F64: {RDI: OUT, RSI: REC}}[case.kind]
        value = machine.run(case.kind, args)
        after = bytes(machine.memory.heap[:USED])
        start, end = OUT - HEAP_BASE, OUT - HEAP_BASE + OUT_SIZE
        if after[:start] + after[end:] != before[:start] + before[end:]:
            raise Halt("state changed outside the result")
        if case.kind == RATE:
            return before, ("xmm", machine.xmm[0] & MASK[8], self.log, ())
        if case.kind == RATE_INT:
            return before, ("rax", value, self.log, ())
        if value != OUT:
            raise Halt("result pointer")
        return before, ("out", after[start:end], self.log, ())


def base_records():
    rows = [
        ("empty market", record()),
        ("half used", record(a=50, b=100)),
        ("at the bend", record(a=80, b=100)),
        ("one unit above the bend", record(a=800000000000001, b=1000000000000000)),
        ("one unit below the bend", record(a=799999999999999, b=1000000000000000)),
        ("fully used", record(a=100, b=100)),
        ("borrow above supply", record(a=300, b=100)),
        ("min floor", record(a=1, b=10 ** 14, mn=2 * 10 ** 11)),
        ("rounding low arm", record(a=7, b=9, mn=123456789, kr=987654321012, k=33333333333333)),
        ("rounding high arm", record(a=8, b=9, kr=987654321012, mx=7777777777777, k=33333333333333)),
        ("bend below floor", record(a=1, b=10, mn=9 * 10 ** 12, kr=10 ** 12, k=5 * 10 ** 13)),
        ("bend equal to floor", record(a=1, b=10, mn=10 ** 12, kr=10 ** 12, k=5 * 10 ** 13)),
        ("top below bend", record(a=9, b=10, kr=9 * 10 ** 12, mx=10 ** 12, k=5 * 10 ** 13)),
        ("top equal to bend", record(a=9, b=10, kr=9 * 10 ** 12, mx=9 * 10 ** 12, k=5 * 10 ** 13)),
        ("kink zero, some use", record(a=1, b=4, kr=10 ** 12, mx=10 ** 13, k=0)),
        ("kink zero, no use", record(kr=10 ** 12, mx=10 ** 13, k=0)),
        ("kink at one", record(a=1, b=4, kr=10 ** 12, mx=10 ** 13, k=E14)),
        ("kink at one, fully used", record(a=5, b=4, kr=10 ** 12, mx=10 ** 13, k=E14)),
        ("kink past one", record(a=9, b=4, kr=10 ** 12, mx=10 ** 13, k=E14 + 5)),
        ("kink just below one", record(a=9, b=4, kr=10 ** 12, mx=10 ** 13, k=E14 - 1)),
        ("ceil adds one", record(a=3, ia=E14 + 1, b=1000000, ib=E14)),
        ("exact product no ceil", record(a=3, ia=2 * E14, b=1000000, ib=E14)),
        ("borrow index below one", record(a=3, ia=1, b=1, ib=E14)),
        ("supply floors to zero", record(a=3, b=1, ib=1)),
        ("no supply with debt", record(a=3, b=0)),
        ("no shares, index zero", record(a=0, ia=0, b=0, ib=0)),
        ("borrow product at the top word", record(a=TOP, ia=E14, b=TOP, ib=E14)),
        ("ceil crosses 2^64", record(a=1 << 63, ia=2 * E14 + 1, b=1 << 50, ib=E14)),
        ("ceil ends at 2^64", record(a=1 << 63, ia=2 * E14, b=1 << 50, ib=E14)),
        ("ceil ends at 2^64 minus one", record(a=TOP, ia=E14, b=1 << 50, ib=E14)),
        ("borrow overflow with supply overflow", record(a=TOP, ia=TOP, b=TOP, ib=TOP)),
        ("supply just fits", record(a=5, b=TOP, ib=E14)),
        ("supply one past the word", record(a=5, b=1 << 63, ib=2 * E14)),
        ("supply just past the word", record(a=5, b=1 << 63, ib=2 * E14 + 1)),
        ("quotient at 2^64", record(a=1 << 50, b=1, ib=610351562500, ia=E14)),
        ("ratio above the cap by far", record(a=10 ** 18, b=6 * 10 ** 12, ia=E14, ib=1)),
        ("ratio past 2^64", record(a=10 ** 19, b=1, ia=E14, ib=E14)),
        ("ratio just under 2^64", record(a=184467, b=1)),
        ("ratio at the cut", record(a=184468, b=1)),
        ("big rates", record(a=7, b=9, mn=TOP - 100, kr=TOP - 10, mx=TOP, k=5 * 10 ** 13)),
        ("big rates high", record(a=8, b=9, mn=0, kr=TOP - 100, mx=TOP, k=5 * 10 ** 13)),
        ("wide span", record(a=9, b=10, kr=0, mx=TOP, k=0)),
        ("wide span low", record(a=1, b=10, mn=0, kr=TOP, k=99 * 10 ** 12)),
        ("wide span floor one", record(a=1, b=10, mn=1, kr=TOP, k=5 * 10 ** 13)),
        ("supply product one below the guard", record(a=5, b=EDGE_LEFT, ib=EDGE_RIGHT)),
        ("supply product exactly at the guard", record(a=5, b=1 << 63, ib=2 * E14)),
    ]
    faults = [
        ("no borrow shares with a quotient", record(a=0, b=10), {0: 5}),
        ("no supply shares with a quotient", record(a=4, b=0), {1: 5}),
        ("no supply shares with a quotient, zero debt", record(a=0, b=0), {1: 5}),
        ("supply quotient with a high word", record(a=4, b=10), {1: (1 << 64) | 40}),
        ("supply quotient with only a high word", record(a=4, b=10), {1: 1 << 64}),
        ("both quotients zero", record(a=4, b=10), {0: 0, 1: 0}),
        ("low arm quotient high word", record(a=1, b=10), {3: 1 << 64}),
        ("low arm wide quotient", record(a=1, b=10, mn=0, kr=TOP, k=5 * 10 ** 13), {3: E14 * 3}),
        ("low arm guard edge", record(a=1, b=10, mn=0, kr=1 << 63, k=5 * 10 ** 13), {3: (E14 << 1) - 1}),
        ("low arm guard hit", record(a=1, b=10, mn=0, kr=1 << 63, k=5 * 10 ** 13), {3: E14 << 1}),
        ("low arm add wraps", record(a=1, b=10, mn=TOP - 2, kr=TOP, k=5 * 10 ** 13), {4: 3}),
        ("low arm add just fits", record(a=1, b=10, mn=TOP - 2, kr=TOP, k=5 * 10 ** 13), {4: 2}),
        ("high arm quotient high word", record(a=9, b=10), {3: 1 << 64}),
        ("high arm wide quotient", record(a=9, b=10, kr=0, mx=TOP, k=5 * 10 ** 13), {3: E14 * 3}),
        ("high arm guard edge", record(a=9, b=10, kr=0, mx=1 << 63, k=5 * 10 ** 13), {3: (E14 << 1) - 1}),
        ("high arm guard hit", record(a=9, b=10, kr=0, mx=1 << 63, k=5 * 10 ** 13), {3: E14 << 1}),
        ("high arm add wraps", record(a=9, b=10, kr=TOP - 2, mx=TOP, k=5 * 10 ** 13), {4: 3}),
        ("high arm add just fits", record(a=9, b=10, kr=TOP - 2, mx=TOP, k=5 * 10 ** 13), {4: 2}),
        ("high arm kink forced above u", record(a=9, b=10, k=10 ** 15), {2: E14 * 2}),
        ("low arm product at the guard", record(a=1, b=10, mn=0, kr=EDGE_RIGHT, k=5 * 10 ** 13), {3: EDGE_LEFT}),
        ("high arm product at the guard", record(a=9, b=10, kr=0, mx=EDGE_RIGHT, k=5 * 10 ** 13), {3: EDGE_LEFT}),
        ("error path, low arm product at the guard", record(a=0, b=10, mn=0, kr=EDGE_RIGHT, k=5 * 10 ** 13), {0: 5, 2: EDGE_LEFT}),
        ("error path, low arm product past the guard", record(a=0, b=10, mn=0, kr=EDGE_RIGHT + 1, k=5 * 10 ** 13), {0: 5, 2: EDGE_LEFT}),
        ("error path, low arm quotient high word", record(a=0, b=10, mn=0, kr=1 << 40, k=5 * 10 ** 13), {0: 5, 2: 1 << 64}),
        ("error path, low arm sum", record(a=0, b=10, mn=7, kr=11, k=5 * 10 ** 13), {0: 5, 2: E14 // 2}),
    ]
    return [(name, rec, {}) for name, rec in rows] + faults


KINDS = (RATE, RATE_INT, UTIL_WORD, UTIL_F64)


def named_cases():
    rows = []
    for kind in KINDS:
        for name, rec, faults in base_records():
            rows.append(Case(name, kind, rec=rec, faults=faults))
    return rows


def grid_cases():
    """Every small share pair, then a percent sweep across the bend on two curve shapes."""
    for a in range(0, 11):
        for b in range(0, 11):
            for kind in KINDS:
                yield Case("grid a=%d b=%d" % (a, b), kind, rec=record(a=a, b=b))
    configs = ((0, E14, 5 * 10 ** 12, 8 * 10 ** 13), (2 * 10 ** 12, 5 * 10 ** 13, 10 ** 13, 9 * 10 ** 13))
    for mn, mx, kr, k in configs:
        for percent in range(0, 201, 2):
            for kind in KINDS:
                yield Case("sweep %d/%d/%d/%d p=%d" % (mn, mx, kr, k, percent), kind, rec=record(a=percent, b=100, mn=mn, mx=mx, kr=kr, k=k))


def lcg(seed):
    state = seed
    while True:
        state = (state * 0x5851F42D4C957F2D + 0x14057B7EF767814F) & TOP
        yield state


def draw(stream):
    word = next(stream)
    kind = word & 7
    value = next(stream)
    if kind == 0:
        return value
    if kind == 1:
        return value >> (word >> 8 & 63)
    if kind == 2:
        return value % (2 * E14)
    if kind == 3:
        return E14 + (value % 2001) - 1000
    if kind == 4:
        return value % 1000
    if kind == 5:
        return (1 << (word >> 8 & 63)) + (value % 5) - 2 & TOP
    return value % (10 ** 18)


def vector_cases(count, seed=0x1234ABCD):
    stream = lcg(seed)
    for index in range(count):
        rec = record(a=draw(stream), ia=draw(stream), b=draw(stream), ib=draw(stream), mn=draw(stream), mx=draw(stream), kr=draw(stream), k=draw(stream))
        yield Case("v%d" % index, KINDS[index % 4], rec=rec)


def digest_of(outcome):
    kind, value, log, events = outcome
    text = value.hex() if isinstance(value, bytes) else str(value)
    return kind, hashlib.sha256(text.encode()).hexdigest()[:16], len(log), ",".join(events)


def check_stream(harness, cases, rows=None, keep_every=0, variant=frozenset()):
    """Run each case, compare at once, keep only counts and sampled rows."""
    count = 0
    for case in cases:
        before, got = harness.run(case)
        want = spec_run(case, before, variant)
        if got != want:
            raise EvidenceError("case disagrees with the rule list: %s %r %r" % (case.name, got, want))
        if rows is not None and (keep_every == 0 or count % keep_every == 0):
            rows.append(("%#x" % case.kind, case.name) + digest_of(got))
        count += 1
    return count


def first_failure(harness, cases, variant=frozenset()):
    for case in cases:
        try:
            before, got = harness.run(case)
            if got != spec_run(case, before, variant):
                return case
        except (Halt, EvidenceError, KeyError, IndexError, ValueError, OverflowError, ZeroDivisionError, struct.error, Panicked):
            return case
    return None


def run_value(harness, kind, rec):
    return harness.run(Case("probe", kind, rec=rec))[1]


def reciprocal_rows():
    rows = []
    for name, multiplier, shift, limit in (("rate_e10", MUL_RATE, SHIFT_RATE, 1 << 64), ("utilization_e10", MUL_UTIL, SHIFT_UTIL, E14 + 1)):
        spare = multiplier * E10 - (1 << shift)
        worst = (limit - 1) * spare
        if spare <= 0 or worst >= 1 << shift:
            raise EvidenceError("reciprocal bound fails for " + name)
        rows.append((name, "%#x" % multiplier, shift, spare, limit, worst, 1 << shift))
    return rows


def shadow_rows():
    """Largest quotient and product each arm can see, from the argument word limits alone."""
    rows = []
    rows.append(("low arm f", "u < k, so u*1e14/k < 1e14", E14 - 1, "below 2^64"))
    rows.append(("high arm f", "k < u <= 1e14 and (u-k)*1e14/(1e14-k) <= 1e14", E14, "below 2^64"))
    if E14 * TOP >= GUARD:
        raise EvidenceError("product guard is reachable")
    rows.append(("product", "f * (2^64-1) with f <= 1e14", E14 * TOP, "below 1e14*2^64"))
    rows.append(("sum", "base + floor(f*(end-base)/1e14) with f <= 1e14", "end", "below 2^64"))
    rows.append(("kink bound", "the high arm needs k < u <= 1e14", E14 - 1, "k never above 1e14-1 there"))
    return rows


def fault_only_rows(image, table, seen):
    rows = []
    for target in TARGETS:
        chosen = [row.va for row in table[target] if row.va not in seen and row.op not in ("int3", "nop")]
        rows.append((NAMES[target], len(chosen), " ".join("%#x" % va for va in chosen)))
    return rows


def curve_rows(harness):
    configs = ((0, E14, 5 * 10 ** 12, 8 * 10 ** 13), (2 * 10 ** 12, 5 * 10 ** 13, 10 ** 13, 9 * 10 ** 13))
    rows = []
    for mn, mx, kr, k in configs:
        for percent in (0, 25, 50, 75, 80, 90, 100, 150):
            rec = record(a=percent, b=100, mn=mn, mx=mx, kr=kr, k=k)
            word = run_value(harness, RATE_INT, rec)[1]
            value = run_value(harness, RATE, rec)[1]
            rows.append((mn, mx, kr, k, percent, word, repr(to_float(value))))
    return rows


def ratio_rows(harness):
    rows = []
    for name, a, b, ia, ib in (("half", 50, 100, E14, E14), ("full", 100, 100, E14, E14), ("over", 300, 100, E14, E14), ("no supply", 3, 0, E14, E14),
                               ("just under the cut", 184467, 1, E14, E14), ("at the cut", 184468, 1, E14, E14), ("supply past the word", 5, 1 << 63, E14, 2 * E14), ("borrow past the word", TOP, 1, TOP, E14)):
        rec = record(a=a, b=b, ia=ia, ib=ib, mn=1000 * E10, kr=2000 * E10, mx=5000 * E10, k=5 * 10 ** 13)
        rate = run_value(harness, RATE_INT, rec)[1]
        out = run_value(harness, UTIL_WORD, rec)[1]
        result = "err %d" % out[1] if out[0] else "ok %d" % struct.unpack_from("<Q", out, 8)[0]
        rows.append((name, a, b, rate, result, len(run_value(harness, UTIL_WORD, rec)[1])))
    return rows


def delta_rows(harness, cases):
    """Cases where the #94 rule list (switch old94) disagrees with the #115 bytes, with the first difference named."""
    rows = []
    for case in cases:
        before, got = harness.run(case)
        want = spec_run(case, before, frozenset(("old94",)))
        if got == want:
            continue
        if got[1] != want[1]:
            why = "result differs"
        else:
            why = "divide requests %d against %d" % (len(got[2]), len(want[2]))
        rows.append(("%#x" % case.kind, case.name, why, digest_of(got)[1], digest_of(want)[1]))
    return rows


def constant_rows(image, table):
    """Every rip-relative data load and every 64 bit immediate of the four bodies, read from the decoded rows."""
    rows = []
    for target in TARGETS:
        seen = set()
        for row in table[target]:
            for operand in (row.a, row.b):
                if operand and operand[0] == "m" and row.rip_at is not None and operand[1] is None and operand[2] is None and row.op != "calli":
                    va = operand[4]
                    if va in seen:
                        continue
                    seen.add(va)
                    bits = struct.unpack_from("<Q", image.blob, image.offset(va))[0]
                    rows.append((NAMES[target], "%#x" % row.va, "rip %#x" % va, repr(to_float(bits)), "%#x" % bits))
            if row.op == "mov" and row.size >= 10 and row.data[0] & 0xF8 == 0x48 and 0xB8 <= row.data[1] <= 0xBF:
                value = struct.unpack_from("<Q", row.data, 2)[0]
                rows.append((NAMES[target], "%#x" % row.va, "movabs", str(value), "%#x" % value))
    return rows


def site_rows(image):
    rows = []
    text_va, text = image.text_bytes()
    relative = image.relative()
    for name, slot, target in (("rate_f64", SLOT_RATE, RATE), ("utilization_f64", SLOT_UTIL_F64, UTIL_F64)):
        if relative.get(slot) != target:
            raise EvidenceError("slot does not hold the target: %#x" % slot)
        sites = []
        at = 0
        while True:
            at = text.find(b"\xff\x15", at)
            if at < 0:
                break
            if text_va + at + 6 + struct.unpack_from("<i", text, at + 2)[0] == slot:
                sites.append(text_va + at)
            at += 1
        rows.append((name, "%#x" % slot, "%#x" % target, "slot", " ".join("%#x" % site for site in sites)))
    for name, target in (("rate_e10", RATE_INT), ("utilization_e10", UTIL_WORD)):
        sites = []
        at = 0
        while True:
            at = text.find(b"\xe8", at)
            if at < 0 or at + 5 > len(text):
                break
            if text_va + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == target:
                sites.append(text_va + at)
            at += 1
        rows.append((name, "-", "%#x" % target, "direct", " ".join("%#x" % site for site in sites)))
    sites = []
    at = 0
    while True:
        at = text.find(b"\xff\x15", at)
        if at < 0:
            break
        if text_va + at + 6 + struct.unpack_from("<i", text, at + 2)[0] == SLOT_DIV:
            sites.append(text_va + at)
        at += 1
    inside = {target: [s for s in sites if target <= s < image.exact_fde(target)[1]] for target in TARGETS}
    for target in TARGETS:
        rows.append((NAMES[target] + " divide calls", "%#x" % SLOT_DIV, "128 bit divide", "slot", " ".join("%#x" % s for s in inside[target])))
    return rows


def edits_for(image, rows, seen):
    edits = []
    for row in rows:
        if row.va not in seen:
            continue
        data = bytes(image.blob[image.offset(row.va):image.offset(row.va) + row.size])
        if row.op == "jcc":
            at = row.size - 5 if row.size >= 6 else 0
            edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
            continue
        if row.op in ("cmov", "set"):
            at = next(i for i in range(row.size) if data[i] == 0x0F) + 1
            edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
            continue
        if row.imm_at is not None and row.op not in ("call", "jmp"):
            edits.append((row.va, "immediate", {row.va + row.imm_at: data[row.imm_at] ^ 1}))
        at = displacement_at(row, data)
        if at is not None:
            edits.append((row.va, "displacement", {row.va + at: data[at] ^ 8}))
    return edits


def displacement_at(row, data):
    operand = row.a if row.a and row.a[0] == "m" else row.b if row.b and row.b[0] == "m" else None
    if operand is None or operand[5] or operand[1] in (None, RSP) or operand[4] == 0:
        return None
    end = row.size - (row.imm_size or 0)
    value = operand[4]
    if -128 <= value < 128 and data[end - 1] == value & 0xFF:
        return end - 1
    if data[end - 4:end] == struct.pack("<i", value):
        return end - 4
    return None


ERROR_PATH_ONLY = "movabs of 1e14 on the error path, where u is 0: it only multiplies 0 in the low arm, and the high arm that reads it is unreachable with u = 0"
EXPECTED_SURVIVORS = {(0x36A0C4E, "immediate"): ERROR_PATH_ONLY, (0x36A0EA0, "immediate"): ERROR_PATH_ONLY}


def run_mutants(image, table, seen, cases, extra):
    results = []
    control = Harness(image)
    control.machine.step_limit = MUTANT_STEP_LIMIT
    if first_failure(control, cases) is not None:
        raise EvidenceError("an unedited image fails under the mutant step limit")
    for target in TARGETS:
        chosen = [case for case in cases if case.kind == target]
        plain = [case for case in chosen + [c for c in extra if c.kind == target] if not case.faults]
        forced = [case for case in chosen if case.faults]
        for va, kind, patch in edits_for(image, table[target], seen):
            harness = Harness(image, patch)
            harness.machine.step_limit = MUTANT_STEP_LIMIT
            if first_failure(harness, plain) is not None:
                results.append((va, kind, "killed", "plain input"))
            elif first_failure(harness, forced) is not None:
                results.append((va, kind, "killed", "injected quotient only"))
            else:
                results.append((va, kind, "survived", EXPECTED_SURVIVORS.get((va, kind), "UNEXPLAINED")))
    return results


def structural_controls(image, harness, cases):
    """Controls that are not byte edits: a changed digest, an address that is no function, a slot that holds another target."""
    rows = []
    blob = bytearray(image.blob)
    blob[1000] ^= 1
    try:
        digest = hashlib.sha256(bytes(blob)).hexdigest()
        if digest == SHA256:
            raise AssertionError("digest unchanged")
        rows.append(("one flipped file byte changes the SHA-256", "detected"))
    except AssertionError:
        rows.append(("one flipped file byte changes the SHA-256", "MISSED"))
    for label, va in (("address inside a function", RATE_INT + 1), ("address before the body", RATE_INT - 1), ("address in .rodata", 0x459230), ("address past the file", 0x7FFFFFFFFF)):
        try:
            image.exact_fde(va)
            rows.append((label + " is refused as a function start", "MISSED"))
        except EvidenceError:
            rows.append((label + " is refused as a function start", "detected"))
    for label, slot, target in (("rate slot against the integer rate", SLOT_RATE, RATE_INT), ("utilization slot against the rate", SLOT_UTIL_F64, RATE)):
        rows.append((label + " is not a relative slot to that target", "detected" if image.relative().get(slot) != target else "MISSED"))
    probe = next(case for case in cases if case.name == "half used" and case.kind == RATE_INT)
    wrong = Case("wrong kind", UTIL_WORD, rec=probe.rec)
    before, got = harness.run(wrong)
    rows.append(("result of one entry compared with the rule of another", "detected" if got != spec_run(probe, before) else "MISSED"))
    return rows


def analyse(image, vectors=9500, mutate=True):
    harness = Harness(image)
    cases = named_cases()
    outcomes = []
    check_stream(harness, cases, outcomes)
    grid_rows = []
    grid_count = check_stream(harness, grid_cases(), grid_rows, keep_every=2)
    vector_rows = []
    vector_count = check_stream(harness, vector_cases(vectors), vector_rows, keep_every=5)
    seen = set(harness.machine.seen)
    table = {target: decode_range(image, *image.exact_fde(target)) for target in TARGETS}
    unreached = {target: [row.va for row in table[target] if row.va not in seen and row.op not in ("int3", "nop")] for target in TARGETS}
    plain_seen = set()
    probe = Harness(image)
    for case in cases + list(vector_cases(800)):
        if not case.faults:
            probe.run(case)
    plain_seen = set(probe.machine.seen)
    variants = []
    sample = cases + list(vector_cases(120, seed=0x77))
    for name in VARIANTS:
        failure = first_failure(harness, sample, frozenset((name,)))
        variants.append((name, "detected" if failure is not None else "MISSED", failure.name if failure else "-", "%#x" % failure.kind if failure else "-"))
    structural = structural_controls(image, harness, cases)
    result = dict(table=table, cases=cases, outcomes=outcomes, grid_rows=grid_rows, grid_count=grid_count, vector_rows=vector_rows, vector_count=vector_count,
                  unreached=unreached, sites=site_rows(image), constants=constant_rows(image, table), reciprocals=reciprocal_rows(), shadows=shadow_rows(),
                  curve=curve_rows(harness), ratios=ratio_rows(harness), fault_only=fault_only_rows(image, table, plain_seen), variants=variants, structural=structural,
                  delta=delta_rows(harness, cases))
    if mutate:
        extra = list(vector_cases(240))
        result["mutations"] = run_mutants(image, table, plain_seen | seen, cases, extra)
        unexplained = [row for row in result["mutations"] if row[3] == "UNEXPLAINED"]
        if unexplained:
            raise EvidenceError("unexplained survivors: %s" % [(hex(row[0]), row[1]) for row in unexplained])
    return result


def render(result):
    files = {}

    def tsv(name, header, rows):
        lines = ["\t".join(header)] + ["\t".join(str(cell) for cell in row) for row in rows]
        files[name] = "\n".join(lines) + "\n"

    tsv("function-rows.tsv", ("function", "address", "size", "bytes", "operation"),
        [("%#x" % target, "%#x" % row.va, row.size, row.data.hex(), row.op) for target in TARGETS for row in result["table"][target]])
    tsv("call-sites.tsv", ("function", "slot", "target", "form", "sites"), result["sites"])
    tsv("constants.tsv", ("function", "row", "form", "value", "bits"), result["constants"])
    tsv("reciprocals.tsv", ("divide", "multiplier", "shift", "spare", "inputs_below", "worst_error", "two_to_shift"), result["reciprocals"])
    tsv("shadowed-guards.tsv", ("value", "why", "largest", "bound"), result["shadows"])
    tsv("curve-samples.tsv", ("min_rate", "max_rate", "kink_rate", "kink_utilization", "borrowed_per_100_supplied", "rate_e10", "rate_f64"), result["curve"])
    tsv("ratio-edges.tsv", ("case", "borrowed", "supplied", "rate_e10", "utilization_e10", "result_bytes"), result["ratios"])
    tsv("fault-only-rows.tsv", ("function", "rows", "addresses"), result["fault_only"])
    tsv("delta-against-94-rules.tsv", ("entry", "case", "difference", "digest_115", "digest_94_rules"), result["delta"])
    tsv("model-variants.tsv", ("switch", "outcome", "first_case", "entry"), result["variants"])
    tsv("structural-controls.tsv", ("control", "outcome"), result["structural"])
    tsv("outcomes.tsv", ("entry", "case", "form", "result_digest", "divides", "events"), result["outcomes"])
    tsv("grid-outcomes.tsv", ("entry", "case", "form", "result_digest", "divides", "events"), result["grid_rows"])
    tsv("vector-outcomes.tsv", ("entry", "case", "form", "result_digest", "divides", "events"), result["vector_rows"])
    mutations = result.get("mutations", [])
    if mutations:
        tsv("mutations.tsv", ("address", "kind", "outcome", "detail"), [("%#x" % va, k, o, d) for va, k, o, d in mutations])
    killed = sum(1 for row in mutations if row[2] == "killed")
    variants_detected = sum(1 for row in result["variants"] if row[1] == "detected")
    structural_detected = sum(1 for row in result["structural"] if row[1] == "detected")
    total_cases = len(result["cases"]) + result["grid_count"] + result["vector_count"]
    controls = len(result["variants"]) + len(result["structural"]) + killed
    detected = variants_detected + structural_detected + killed
    summary = {
        "binary": "artifacts/node/115/hl-node", "sha256": SHA256,
        "functions": {NAMES[target]: {"address": "%#x" % target, "bytes": sum(row.size for row in result["table"][target]), "instructions": len(result["table"][target]),
                                      "unreached_rows": ["%#x" % va for va in result["unreached"][target]]} for target in TARGETS},
        "named_cases": len(result["cases"]), "grid_cases": result["grid_count"], "vector_cases": result["vector_count"], "delta_cases": len(result["delta"]),
        "model_variants": len(result["variants"]), "structural_controls": len(result["structural"]),
    }
    if mutations:
        summary["mutations"] = {"total": len(mutations), "killed": killed, "survived": sum(1 for r in mutations if r[2] == "survived"),
                                "injected_only": sum(1 for r in mutations if r[3] == "injected quotient only")}
    files["evidence.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    files["measure.json"] = json.dumps({"cases": total_cases, "negative_controls": controls, "negative_detected": detected}, indent=1, sort_keys=True) + "\n"
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    image = load_image()
    files = render(analyse(image))
    args.out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (args.out / name).write_text(text, encoding="ascii", newline="\n")
    print(json.dumps({"files": sorted(files)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
