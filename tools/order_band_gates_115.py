#!/usr/bin/env python3
"""Re-derive the node #115 order price band gates and the spot admission chain around them, from ELF bytes.

Gates 0x3c0f840 (spot) and 0x4488300 (perp) turn order price a and reference price b into
r = float(a)/float(b) - 1 and admit the order when p > |r|, or when p < 1, r > 0 and
1/(1-p) - 1 >= r; every failure is status 0x63 with p*100. The spot gate first refuses tokens found in a
B-tree set (0x195), then follows a two-map chain whose end admits a <= 99999000 (0x1a2) or refuses
(0x100); a token absent from the first map takes the band. The real bytes of both gates run over real
B-tree nodes and map records with only the hash, the two table finders, the bounds panic and the
perp exemption call stubbed, and a separately written specification predicts every run. A symbolic walk
lists every path of the float decision for all inputs. No objdump or readelf output is parsed, and the
binary is never executed. Standard library only.

    python3 tools/order_band_gates_115.py --out <dir>
"""


import argparse
import bisect
import collections
import copy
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
HEAP_SIZE = 0x40000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 200000
MUTANT_STEP_LIMIT = 6000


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
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def to_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Insn:
    __slots__ = ("va", "size", "op", "a", "b", "width", "cc", "target", "next", "imm_at", "imm_size", "rip_at")

    def __init__(self, va, size, op, a=None, b=None, width=8, cc=None, target=None, imm=None, rip_at=None):
        self.va, self.size, self.op, self.a, self.b = va, size, op, a, b
        self.width, self.cc, self.target = width, cc, target
        self.next = va + size
        self.imm_at, self.imm_size = imm if imm else (None, None)
        self.rip_at = rip_at


GROUP1 = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
SHIFTS = {0: "rol", 1: "ror", 2: "rcl", 3: "rcr", 4: "shl", 5: "shr", 6: "shl", 7: "sar"}  # 6 is sal, the shl alias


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
    if byte == 0x90:
        if rex & 1:
            return finish("xchg", ("r", RAX), ("r", 8), width)
        return finish("nop")
    if byte == 0x98:
        return finish("cdqe" if wide else "cbw" if opsize else "cwde")
    if byte == 0x99:
        return finish("cqo" if wide else "cwd" if opsize else "cdq")
    if byte in (0x9E, 0x9F):
        # SAHF/LAHF always move AH, with or without REX or 66.
        return finish("sahf" if byte == 0x9E else "lahf", w=1)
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
    if not opsize and not rep and not repne and not rex and byte == 0x62 and window[pos] & 0x0F == 0x03 and window[pos + 1] & 0x87 == 0x05 and window[pos + 2] & 0x60 != 0x60 and window[pos + 2] & 0x18 == 0x08 and window[pos + 2] & 0x07 and window[pos + 3] == 0x0a and window[pos + 4] >> 6 != 3:
        # AVX512F VRNDSCALESS, the masked
        # scalar memory-source form
        # (EVEX.NDS.LIG.66.0F3A.W0 0A /r
        # ib mem32, writemask aaa=k1-k7
        # merging or zeroing, pp=66,
        # m-mmmm=0F3A; P0 low nibble 0011
        # fixes reserved bits and
        # m-mmmm=0F3A, P1 masked 0x87 ==
        # 0x05 fixes EVEX.W=0, EVEX.U=1
        # and pp=66 with EVEX.vvvv the
        # inverted first source, P2
        # fixes EVEX.b=0 and EVEX.V'=1
        # with aaa=1-7 and z either way,
        # and EVEX.L'L != 11 as L'L is
        # ignored (LIG) for 00/01/10; the
        # first source is therefore
        # xmm0-15): the destination is
        # the ModRM reg field and the
        # second source is memory only
        # (mod != 3, disp8 scaled by
        # 4), followed by the imm8
        # rounding control; the first
        # source, imm8, aaa and z pack
        # into cc as src1 | imm8 << 4 |
        # aaa << 12 | z << 15. Registers
        # above xmm15 (EVEX.R' extension
        # for the destination, or
        # EVEX.V'=0 for the first
        # source) are rejected, as only
        # xmm0-15 are modelled. The
        # masked register form, the
        # unmasked form, EVEX.b with a
        # register operand (SAE), the
        # other width and opcodes 08/09
        # (vrndscaleps/pd) execute
        # natively as separate variants
        # outside this scope; L'L=11,
        # EVEX.b with a memory operand,
        # z without a mask, pp other
        # than 66, EVEX.U=0, m-mmmm
        # other than 0F3A, W not
        # matching the opcode, the
        # reserved EVEX P0 bit, and a
        # legacy prefix or REX before
        # the EVEX prefix are native #UD.
        evex_x = 0 if window[pos] & 0x40 else 8
        evex_b = 0 if window[pos] & 0x20 else 8
        evex_rr = 0 if window[pos] & 0x10 else 16
        width = 4
        src = (~(window[pos + 1] >> 3)) & 0x0F
        aaa = window[pos + 2] & 7
        z = window[pos + 2] >> 7
        pos += 4
        mod_rm = window[pos]
        pos += 1
        mod, reg, rm = mod_rm >> 6, (mod_rm >> 3) & 7, mod_rm & 7
        dest = reg | (0 if window[pos - 5] & 0x80 else 8) | evex_rr
        if dest > 15:
            raise EvidenceError("vrndscaless register at %#x" % va)
        operand = None
        base, index, scale, rip = None, None, 1, False
        if rm == 4:
            sib = window[pos]
            pos += 1
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | evex_x
            if index == 4:
                index = None
            base = (sib & 7) | evex_b
            if sib & 7 == 5 and mod == 0:
                base = None
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
                operand = ("m", base, index, scale, disp, False)
        elif rm == 5 and mod == 0:
            rip = True
        else:
            base = rm | evex_b
        if operand is None:
            disp = 0
            if mod == 1:
                disp = struct.unpack_from("<b", window, pos)[0] * width
                pos += 1
            elif mod == 2 or rip:
                if rip:
                    rip_at = pos
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
            operand = ("m", base, index, scale, disp, rip)
        imm8 = window[pos]
        pos += 1
        return finish("vrndscaless", ("x", dest), operand, width,
                      cc=src | imm8 << 4 | aaa << 12 | z << 15)
    if not opsize and not rep and not repne and not rex and byte == 0x62 and window[pos] & 0x0F == 0x03 and window[pos + 1] & 0x87 == 0x85 and window[pos + 2] & 0x60 != 0x60 and window[pos + 2] & 0x18 == 0x08 and window[pos + 2] & 0x07 and window[pos + 3] == 0x0b and window[pos + 4] >> 6 != 3:
        # AVX512F VRNDSCALESD, the masked
        # scalar memory-source form
        # (EVEX.NDS.LIG.66.0F3A.W1 0B /r
        # ib mem64, writemask aaa=k1-k7
        # merging or zeroing, pp=66,
        # m-mmmm=0F3A; P0 low nibble 0011
        # fixes reserved bits and
        # m-mmmm=0F3A, P1 masked 0x87 ==
        # 0x85 fixes EVEX.W=1, EVEX.U=1
        # and pp=66 with EVEX.vvvv the
        # inverted first source, P2
        # fixes EVEX.b=0 and EVEX.V'=1
        # with aaa=1-7 and z either way,
        # and EVEX.L'L != 11 as L'L is
        # ignored (LIG) for 00/01/10; the
        # first source is therefore
        # xmm0-15): the destination is
        # the ModRM reg field and the
        # second source is memory only
        # (mod != 3, disp8 scaled by
        # 8), followed by the imm8
        # rounding control; the first
        # source, imm8, aaa and z pack
        # into cc as src1 | imm8 << 4 |
        # aaa << 12 | z << 15. Registers
        # above xmm15 (EVEX.R' extension
        # for the destination, or
        # EVEX.V'=0 for the first
        # source) are rejected, as only
        # xmm0-15 are modelled. The
        # masked register form, the
        # unmasked form, EVEX.b with a
        # register operand (SAE), the
        # other width and opcodes 08/09
        # (vrndscaleps/pd) execute
        # natively as separate variants
        # outside this scope; L'L=11,
        # EVEX.b with a memory operand,
        # z without a mask, pp other
        # than 66, EVEX.U=0, m-mmmm
        # other than 0F3A, W not
        # matching the opcode, the
        # reserved EVEX P0 bit, and a
        # legacy prefix or REX before
        # the EVEX prefix are native #UD.
        evex_x = 0 if window[pos] & 0x40 else 8
        evex_b = 0 if window[pos] & 0x20 else 8
        evex_rr = 0 if window[pos] & 0x10 else 16
        width = 8
        src = (~(window[pos + 1] >> 3)) & 0x0F
        aaa = window[pos + 2] & 7
        z = window[pos + 2] >> 7
        pos += 4
        mod_rm = window[pos]
        pos += 1
        mod, reg, rm = mod_rm >> 6, (mod_rm >> 3) & 7, mod_rm & 7
        dest = reg | (0 if window[pos - 5] & 0x80 else 8) | evex_rr
        if dest > 15:
            raise EvidenceError("vrndscalesd register at %#x" % va)
        operand = None
        base, index, scale, rip = None, None, 1, False
        if rm == 4:
            sib = window[pos]
            pos += 1
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | evex_x
            if index == 4:
                index = None
            base = (sib & 7) | evex_b
            if sib & 7 == 5 and mod == 0:
                base = None
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
                operand = ("m", base, index, scale, disp, False)
        elif rm == 5 and mod == 0:
            rip = True
        else:
            base = rm | evex_b
        if operand is None:
            disp = 0
            if mod == 1:
                disp = struct.unpack_from("<b", window, pos)[0] * width
                pos += 1
            elif mod == 2 or rip:
                if rip:
                    rip_at = pos
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
            operand = ("m", base, index, scale, disp, rip)
        imm8 = window[pos]
        pos += 1
        return finish("vrndscalesd", ("x", dest), operand, width,
                      cc=src | imm8 << 4 | aaa << 12 | z << 15)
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
        raise EvidenceError("unsupported group 5 opcode at %#x" % va)
    if byte == 0x0F:
        two = window[pos]
        pos += 1
        if two == 0x0B:
            return finish("ud2")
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
        if two == 0x71 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (2, 4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({2: "psrlw", 4: "psraw", 6: "psllw"}[reg & 7], rm, ("i", value), 16)
        if two == 0x72 and opsize:
            reg, rm = modrm(True)
            if reg & 7 != 2:
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrld", rm, ("i", value), 16)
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
                  (0x54, True): "andpd", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x60, True): "punpcklbw",
                  (0x74, True): "pcmpeqb", (0x76, True): "pcmpeqd"}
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
        if two == 0xBC and rep:
            reg, rm = modrm()
            return finish("tzcnt", ("r", reg), rm, width)
        if two == 0x7E and rep:
            reg, rm = modrm(True)
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x6E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x7E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", rm, ("x", reg), 8)
        if 0x40 <= two <= 0x4F:
            reg, rm = modrm()
            return finish("cmov", ("r", reg), rm, width, cc=two & 15)
        if 0x80 <= two <= 0x8F:
            rel = immediate(4)
            return finish("jcc", cc=two & 15, target=va + pos + rel)
        if 0x90 <= two <= 0x9F:
            _, rm = modrm()
            return finish("set", rm, w=1, cc=two & 15)
        if two in (0xBE, 0xBF):
            reg, rm = modrm()
            if two == 0xBE and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                raise EvidenceError("high byte register at %#x" % va)
            return finish("movsx", ("r", reg), rm, width, cc=1 if two == 0xBE else 2)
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
        if two == 0xAD:
            reg, rm = modrm()
            return finish("shrd", rm, ("r", reg), width)
        if two in (0xB0, 0xB1):
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), 1 if two == 0xB0 else width)
        if two == 0xB8 and rep and not repne:
            reg, rm = modrm()
            return finish("popcnt", ("r", reg), rm, width)
        if 0xC8 <= two <= 0xCF:
            return finish("bswap", ("r", (two & 7) | ((rex & 1) << 3)), w=width)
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
        rows.append(row)
        va = row.next
    if va != end:
        raise EvidenceError("decoder overran FDE end at %#x" % end)
    return rows


_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with AttributeError -- in reset() only after the stack
    # had already been refilled -- instead of the ValueError every
    # other malformed state gets. Preflight before any state moves.
    # Only an exact str key is the documented field: a str-subclass
    # key hash-equal to the field name was found by attribute
    # lookup, so the model read a key that is not the documented
    # field. A respelled field refuses like a deleted one, before
    # any state moves.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    for name in names:
        if type(state) is dict:
            if not any(type(key) is str and key == name
                       for key in state):
                raise ValueError("state is missing field %r" % name)
        elif getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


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
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics")
        self.stack[:] = self.fresh[0]
        self.heap[:used] = memoryview(self.fresh[1])[:used]

    def locate(self, addr, count):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics")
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
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics")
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
        self.k = [0] * 8
        self.cf = self.zf = self.sf = self.of = self.pf = False
        self.seen = set()
        self.steps = 0
        self.keep_rdx = False
        self.step_limit = STEP_LIMIT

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
            return self.get(row.a, 8)
        elif op == "calli":
            target = self.get(row.a, 8)
            if target in self.real:
                self.push(row.next)
                return target
            hook = self.slots.get(target)
            if not hook:
                raise Halt("unmodelled indirect call at %#x" % row.va)
            self.stub(hook)
        elif op == "ret":
            return self.pop()
        elif op == "movsx":
            value = self.get(row.b, row.cc)
            self.put(row.a, width, value - (1 << (8 * row.cc)) if value & SIGN[row.cc] else value)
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
            if not count:  # flags stay; a 32-bit register's upper half clears
                self.put(row.a, width, value)
            else:
                bits = 8 * width
                if op in ("rol", "ror"):
                    n = count % bits
                    if op == "rol":
                        result = ((value << n) | (value >> (bits - n))) & MASK[width] if n else value
                        self.cf = bool(result & 1)
                    else:
                        result = ((value >> n) | (value << (bits - n))) & MASK[width] if n else value
                        self.cf = bool(result & SIGN[width])
                else:
                    n = count % (bits + 1)
                    result = value
                    if n:
                        ring = value | (int(self.cf) << bits)
                        if op == "rcl":
                            ring = ((ring << n) | (ring >> (bits + 1 - n))) & ((1 << (bits + 1)) - 1)
                        else:
                            ring = ((ring >> n) | (ring << (bits + 1 - n))) & ((1 << (bits + 1)) - 1)
                        result = ring & MASK[width]
                        self.cf = bool(ring >> bits & 1)
                self.put(row.a, width, result)
                if count == 1:
                    if op in ("rol", "rcl"):
                        self.of = bool(result & SIGN[width]) != self.cf
                    else:
                        self.of = bool(result & SIGN[width]) != bool(result & (SIGN[width] >> 1))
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
            self.put(row.a, width, result)  # also for count 0: a 32-bit register's upper half clears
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
        elif op == "cmpxchg":
            current = self.get(row.a, width)
            wanted = self.regs[RAX] & MASK[width]
            self.add_sub(wanted, current, 0, width, True)
            if wanted == current:
                self.put(row.a, width, self.get(row.b, width))
            else:
                self.put(("r", RAX), width, current)
        elif op == "popcnt":
            source = self.get(row.b, width)
            self.cf = self.of = self.sf = self.pf = False
            self.zf = source == 0
            self.put(row.a, width, bin(source).count("1"))
        elif op == "bswap":
            self.put(row.a, width, int.from_bytes(self.get(row.a, width).to_bytes(width, "little"), "big"))
        elif op == "lahf":
            # AH = SF:ZF:0:AF:0:PF:1:CF; AF is not modelled in this
            # copy and reads as 0, like the other unmodelled flag bits.
            ah = (int(self.sf) << 7 | int(self.zf) << 6
                  | int(self.pf) << 2 | 1 << 1 | int(self.cf))
            self.regs[RAX] = (self.regs[RAX] & ~0xFF00) | ah << 8
        elif op == "sahf":
            # SF/ZF/PF/CF load from AH; OF is not affected.
            ah = self.regs[RAX] >> 8 & 0xFF
            self.sf = bool(ah & 0x80)
            self.zf = bool(ah & 0x40)
            self.pf = bool(ah & 0x04)
            self.cf = bool(ah & 0x01)
        elif op == "xchg":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, second)
            self.put(row.b, width, first)
        elif op == "bsr":
            source = self.get(row.b, width)
            self.zf = source == 0
            if source:
                self.put(row.a, width, source.bit_length() - 1)
        elif op == "lzcnt":
            source = self.get(row.b, width)
            count = 8 * width - source.bit_length() if source else 8 * width
            self.cf = source == 0
            self.zf = count == 0
            self.put(row.a, width, count)
        elif op in ("shld", "shrd"):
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
            else:  # flags stay; a 32-bit register's upper half clears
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
            bits = 8 * width
            divisor = self.get(row.a, width)
            divisor -= (divisor >> (bits - 1)) << bits
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            if width == 1:
                # Byte idiv is AL = AX / src, AH = AX % src; RDX untouched.
                dividend = self.regs[RAX] & MASK[2]
                dividend -= (dividend >> 15) << 16
            else:
                dividend = (self.regs[RDX] & MASK[width]) << bits | (self.regs[RAX] & MASK[width])
                dividend -= (dividend >> (2 * bits - 1)) << (2 * bits)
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
                if right == 0.0:
                    result = left + left if left != left else -math.nan if left == 0.0 else math.copysign(math.inf, left) * math.copysign(1.0, right)
                else:
                    result = left / right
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
        elif op == "vrndscaless":
            # AVX512F masked VRNDSCALESS
            # (EVEX.LIG.66.0F3A.W0
            # 0A /r ib, memory
            # source): only the low
            # float32 lane is computed,
            # selected by writemask bit 0
            # only. Bit 0 set: the memory
            # second source is rounded to
            # imm8[7:4] fraction bits
            # (quantum 2**-imm8[7:4]);
            # mode imm8[1:0] is
            # nearest-even/floor/ceil/
            # truncate when imm8[2]=0, the
            # MXCSR mode (default
            # nearest-even modelled,
            # imm8[1:0] ignored) when
            # imm8[2]=1, and imm8[3] (SAE)
            # does not change the result.
            # Ties go to the even multiple
            # under nearest-even, a zero
            # result keeps the source
            # sign, NaN is quieted with
            # sign and payload kept,
            # infinities and values already
            # a multiple of the quantum
            # (including the largest finite
            # values) are unchanged, and
            # denormals round to a signed
            # zero at these quanta. Bit 0
            # clear keeps the old
            # destination low 32 bits
            # under merging or zeroes them
            # under z, with no SNaN
            # quieting. Destination bits
            # above the low lane are copied
            # from src1 in every case.
            # row.cc packs src1 (bits 3:0),
            # imm8 (bits 11:4), aaa (bits
            # 14:12) and z (bit 15). Mask
            # bits above bit 0 are ignored.
            # The writemask, src1 and old
            # destination are read before
            # the destination write, so it
            # may alias src1.
            # Native-verified.
            src1 = self.xmm[row.cc & 0x0F]
            old = self.xmm[row.a[1]]
            writemask = self.k[(row.cc >> 12) & 7]
            imm8 = (row.cc >> 4) & 0xFF
            if not writemask & 1:
                lane = 0 if row.cc >> 15 else old & 0xffffffff
            else:
                b = self.vector(row.b) & 0xffffffff
                sign = b & 0x80000000
                b_exp = (b >> 23) & 0xff
                b_frac = b & 0x7fffff
                if b_exp == 0xff and b_frac:
                    lane = b | 0x400000
                elif b_exp == 0xff or (b_exp == 0 and b_frac == 0):
                    lane = b
                else:
                    if b_exp == 0:
                        sig = b_frac
                        e = -149
                    else:
                        sig = b_frac | 0x800000
                        e = b_exp - 150
                    frac = imm8 >> 4
                    drop = -(e + frac)
                    if drop <= 0:
                        lane = b
                    else:
                        q = sig >> drop
                        rem = sig & ((1 << drop) - 1)
                        mode = 0 if imm8 & 4 else imm8 & 3
                        if rem and (mode == 1 and sign or
                                    mode == 2 and not sign or
                                    mode == 0 and (rem > (1 << (drop - 1)) or
                                                   rem == (1 << (drop - 1))
                                                   and q & 1)):
                            q += 1
                        if q == 0:
                            lane = sign
                        else:
                            e2 = -frac
                            while q < 0x800000:
                                q <<= 1
                                e2 -= 1
                            while q >= 0x1000000:
                                q >>= 1
                                e2 += 1
                            out_exp = e2 + 23 + 127
                            if out_exp >= 255:
                                lane = sign | 0x7f800000
                            elif out_exp > 0:
                                lane = (sign | out_exp << 23 |
                                        (q & 0x7fffff))
                            else:
                                lane = sign | (q >> (1 - out_exp))
            self.xmm[row.a[1]] = (src1 & ~0xffffffff) | lane
        elif op == "vrndscalesd":
            # AVX512F masked VRNDSCALESD
            # (EVEX.LIG.66.0F3A.W1
            # 0B /r ib, memory
            # source): only the low
            # float64 lane is computed,
            # selected by writemask bit 0
            # only. Bit 0 set: the memory
            # second source is rounded to
            # imm8[7:4] fraction bits
            # (quantum 2**-imm8[7:4]);
            # mode imm8[1:0] is
            # nearest-even/floor/ceil/
            # truncate when imm8[2]=0, the
            # MXCSR mode (default
            # nearest-even modelled,
            # imm8[1:0] ignored) when
            # imm8[2]=1, and imm8[3] (SAE)
            # does not change the result.
            # Ties go to the even multiple
            # under nearest-even, a zero
            # result keeps the source
            # sign, NaN is quieted with
            # sign and payload kept,
            # infinities and values already
            # a multiple of the quantum
            # (including the largest finite
            # values) are unchanged, and
            # denormals round to a signed
            # zero at these quanta. Bit 0
            # clear keeps the old
            # destination low 64 bits
            # under merging or zeroes them
            # under z, with no SNaN
            # quieting. Destination bits
            # above the low lane are copied
            # from src1 in every case.
            # row.cc packs src1 (bits 3:0),
            # imm8 (bits 11:4), aaa (bits
            # 14:12) and z (bit 15). Mask
            # bits above bit 0 are ignored.
            # The writemask, src1 and old
            # destination are read before
            # the destination write, so it
            # may alias src1.
            # Native-verified.
            src1 = self.xmm[row.cc & 0x0F]
            old = self.xmm[row.a[1]]
            writemask = self.k[(row.cc >> 12) & 7]
            imm8 = (row.cc >> 4) & 0xFF
            if not writemask & 1:
                lane = 0 if row.cc >> 15 else old & 0xffffffffffffffff
            else:
                b = self.vector(row.b) & 0xffffffffffffffff
                sign = b & 0x8000000000000000
                b_exp = (b >> 52) & 0x7ff
                b_frac = b & 0xfffffffffffff
                if b_exp == 0x7ff and b_frac:
                    lane = b | 0x8000000000000
                elif b_exp == 0x7ff or (b_exp == 0 and b_frac == 0):
                    lane = b
                else:
                    if b_exp == 0:
                        sig = b_frac
                        e = -1074
                    else:
                        sig = b_frac | 0x10000000000000
                        e = b_exp - 1075
                    frac = imm8 >> 4
                    drop = -(e + frac)
                    if drop <= 0:
                        lane = b
                    else:
                        q = sig >> drop
                        rem = sig & ((1 << drop) - 1)
                        mode = 0 if imm8 & 4 else imm8 & 3
                        if rem and (mode == 1 and sign or
                                    mode == 2 and not sign or
                                    mode == 0 and (rem > (1 << (drop - 1)) or
                                                   rem == (1 << (drop - 1))
                                                   and q & 1)):
                            q += 1
                        if q == 0:
                            lane = sign
                        else:
                            e2 = -frac
                            while q < 0x10000000000000:
                                q <<= 1
                                e2 -= 1
                            while q >= 0x20000000000000:
                                q >>= 1
                                e2 += 1
                            out_exp = e2 + 52 + 1023
                            if out_exp >= 2047:
                                lane = sign | 0x7ff0000000000000
                            elif out_exp > 0:
                                lane = (sign | out_exp << 52 |
                                        (q & 0xfffffffffffff))
                            else:
                                lane = sign | (q >> (1 - out_exp))
            self.xmm[row.a[1]] = (src1 & ~0xffffffffffffffff) | lane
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
        elif op == "psrld":
            value = self.xmm[row.a[1]]
            self.xmm[row.a[1]] = sum(((((value >> shift) & MASK[4]) >> row.b[1]) if row.b[1] < 32 else 0) << shift
                                     for shift in (0, 32, 64, 96))
        else:
            raise Halt("unmodelled operation %s at %#x" % (op, row.va))

    def vector(self, operand):
        if operand[0] == "x":
            return self.xmm[operand[1]]
        return int.from_bytes(self.memory.bytes_at(self.address(operand), 16), "little")



# ---- targets ----



# ---- targets, layout and status words (all read from the bytes, see the README) ----

SPOT_GATE = 0x3C0F840
PERP_GATE = 0x4488300
GATE_SLOTS = (0x64E6A88, 0x64E6A90)
HASH = 0x47172C0
FIND_FIRST = 0x3ED2180
FIND_SECOND = 0x3ED2280
SLOT_EXEMPT = 0x64E5AE8
SLOT_BOUNDS = 0x64DF620
BOUNDS_META = 0x6476678
BOUNDS_INDEX = 0x6493B30
CONVERT_START = {"spot": 0x3C0F9A7, "perp": 0x4488325}
JOIN = {"spot": 0x3C0FAC3, "perp": 0x4488390}
TAG_TABLE = 0x7D8C1C
DISPLAY = 0x46EF710

TAG_OK = 0x1A2
TAG_BAND = 0x63
TAG_INVALID = 0x195
TAG_LARGE = 0x100
CAP = 0x5F5DD18
SCALE = 100.0
VOTE_LOW = 0.2
VOTE_HIGH = 0.99

ABS_MASK = bytes.fromhex("ffffffffffffff7fffffffffffffff7f")
CONVERT_OPS = ("movq", "movq", "punpckldq", "movx", "subpd", "movx", "unpckhpd", "addsd",
               "movq", "punpckldq", "subpd", "movx", "unpckhpd", "addsd")
CONVERT_CONSTANTS = {"exponents": bytes.fromhex("0000304300003045"), "offsets": bytes.fromhex("00000000000030430000000000003045")}

META_POINTER = 0x18
META_COUNT = 0x20
META_STRIDE = 0x20
FIRST_TABLE = 0x58
FIRST_ENTRIES = 0x60
FIRST_COUNT = 0x68
FIRST_HASHER = 0x90
FIRST_STRIDE = 24
SECOND_TABLE = 0xE8
SECOND_ENTRIES = 0xF0
SECOND_COUNT = 0xF8
SECOND_HASHER = 0x120
SECOND_STRIDE = 0xA0
SECOND_VALUE = 0x98
TREE_ROOT = 0x210
TREE_HEIGHT = 0x218
NODE_KEYS = 8
NODE_LEN = 0x62
NODE_EDGES = 0x68

HEAP_USED = 0x14000
OUT = HEAP_BASE + 0x100
CONTEXT = HEAP_BASE + 0x1000
META = HEAP_BASE + 0x3800
NODES = HEAP_BASE + 0x4000
FIRST_ROWS = HEAP_BASE + 0x8400
SECOND_ROWS = HEAP_BASE + 0x9400
BOUNDS_MARK = 0xD0000001
DECOY = 0xC3C3C3C3C3C3C3C3
USER_MARK = 0xB7B7B7B7B7B7B7B0
UNUSED_MARK = 0xE1E1E1E1E1E1E1E0
HASH_FIRST = 0x1111AAAA00000001
HASH_SECOND = 0x2222BBBB00000002
HASH_KEYS = {FIRST_HASHER: (0x6A6A000000000001, 0x6A6A000000000002), SECOND_HASHER: (0x6B6B000000000001, 0x6B6B000000000002)}

TREES = ("none", "root_miss", "root_hit", "leaf_miss", "leaf_hit", "deep_miss", "deep_hit", "leaf_above", "deep_above")
FIRSTS = ("none", "single_hit", "single_miss", "multi_hit", "multi_miss", "multi_last", "multi_oob")
SECONDS = ("none", "single_hit", "single_miss", "multi_hit", "multi_miss", "multi_oob", "multi_null")


# ---- specification, written from the claim and not from the walker ----

def band_ratio(a, b):
    left, right = float(a), float(b)
    if right == 0.0:
        return math.nan if left == 0.0 else math.inf
    return left / right - 1.0


def band_admits(a, b, p):
    ratio = band_ratio(a, b)
    if abs(ratio) < p:
        return True
    if p < 1.0 and ratio > 0.0:
        return 1.0 / (1.0 - p) - 1.0 >= ratio
    return False


def band_outcome(a, b, p):
    if band_admits(a, b, p):
        return TAG_OK, None
    return TAG_BAND, to_bits(p * SCALE)


class Case:
    KEYS = {"kind": "spot", "a": 100, "b": 100, "p": 0.5, "index": 1, "count": 3, "token": 7, "tree": "none", "first": "none",
            "second": "none", "value": 0x51, "exempt": 0}

    def __init__(self, **extra):
        for key, value in self.KEYS.items():
            setattr(self, key, extra.pop(key, value))
        if extra:
            raise ValueError("unknown case field %r" % sorted(extra))


def first_count(kind):
    return {"none": 0, "single_hit": 1, "single_miss": 1}.get(kind, 3)


def second_count(kind):
    return {"none": 0, "single_hit": 1, "single_miss": 1}.get(kind, 3)


FIRST_INDEX = {"multi_hit": 1, "multi_last": 2, "multi_oob": 3}
SECOND_INDEX = {"multi_hit": 2, "multi_oob": 3, "multi_null": 1}


def cap_outcome(a):
    return (TAG_OK, None) if a <= CAP else (TAG_LARGE, None)


def spec(case):
    """(kind, tag or location, payload, calls) for one gate run."""
    if case.kind == "perp":
        if case.exempt & 0xFF:
            return "tag", TAG_OK, None, ("exempt",)
        tag, payload = band_outcome(case.a, case.b, case.p)
        return "tag", tag, payload, ("exempt",)
    if case.index >= case.count:
        return "panic", BOUNDS_META, (case.index, case.count), ()
    if case.tree in ("root_hit", "leaf_hit", "deep_hit"):
        return "tag", TAG_INVALID, None, ()
    calls = []
    if case.first == "none" or case.first in ("single_miss",):
        tag, payload = band_outcome(case.a, case.b, case.p)
        return "tag", tag, payload, ()
    if case.first == "single_hit":
        pass
    else:
        calls += ["hash", "find1"]
        if case.first == "multi_miss":
            tag, payload = band_outcome(case.a, case.b, case.p)
            return "tag", tag, payload, tuple(calls)
        if FIRST_INDEX[case.first] >= 3:
            return "panic", BOUNDS_INDEX, (3, 3), tuple(calls)
    if case.second == "none" or case.second == "single_miss":
        return "tag", TAG_INVALID, None, tuple(calls)
    if case.second == "single_hit":
        tag, payload = cap_outcome(case.a)
        return "tag", tag, payload, tuple(calls)
    calls += ["hash", "find2"]
    if case.second == "multi_miss":
        return "tag", TAG_INVALID, None, tuple(calls)
    if case.second == "multi_oob":
        return "panic", BOUNDS_INDEX, (3, 3), tuple(calls)
    if case.second == "multi_null":
        return "tag", TAG_INVALID, None, tuple(calls)
    tag, payload = cap_outcome(case.a)
    return "tag", tag, payload, tuple(calls)


# ---- real bytes over real B-tree nodes and map records ----

class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        self.machine = Machine(image, patches)
        relative = image.relative()
        memory = self.machine.memory
        hooks = {}
        for slot, mark, hook in ((SLOT_EXEMPT, None, self.on_exempt), (SLOT_BOUNDS, BOUNDS_MARK, self.on_bounds)):
            target = relative.get(slot, mark)
            if target is None:
                raise EvidenceError("slot has no target: %#x" % slot)
            memory.statics[slot] = target
            hooks[target] = hook
        self.machine.slots = hooks
        self.machine.calls = {HASH: self.on_hash, FIND_FIRST: self.on_find_first, FIND_SECOND: self.on_find_second}
        self.case = None
        self.events = []
        self.log = None

    def on_exempt(self, machine):
        self.events.append("exempt")
        if machine.regs[RDI] != USER_MARK:
            raise Halt("exemption argument differs")
        machine.regs[RAX] = POISON & ~0xFF | self.case.exempt & 0xFF

    def on_bounds(self, machine):
        raise Panicked((machine.regs[RDX], machine.regs[RDI], machine.regs[RSI]))

    def on_hash(self, machine):
        self.events.append("hash")
        memory = machine.memory
        for field, marker in ((FIRST_HASHER, HASH_FIRST), (SECOND_HASHER, HASH_SECOND)):
            if (machine.regs[RDI], machine.regs[RSI]) == HASH_KEYS[field]:
                machine.regs[RAX] = marker
                return
        raise Halt("hash arguments differ")

    def on_find(self, machine, name, table, marker, key, kind, hit_index):
        self.events.append(name)
        if machine.regs[RDI] != CONTEXT + table or machine.regs[RSI] != marker:
            raise Halt("%s arguments differ" % name)
        if machine.memory.read(machine.regs[RDX], 8) != key:
            raise Halt("%s key differs" % name)
        found = kind in ("multi_hit", "multi_last", "multi_oob", "multi_null")
        machine.regs[RAX] = POISON & ~0xFF | int(found)
        machine.regs[RDX] = hit_index if found else DECOY
        machine.keep_rdx = True

    def on_find_first(self, machine):
        self.on_find(machine, "find1", FIRST_TABLE, HASH_FIRST, self.case.token, self.case.first, FIRST_INDEX.get(self.case.first, 0))

    def on_find_second(self, machine):
        self.on_find(machine, "find2", SECOND_TABLE, HASH_SECOND, self.case.value, self.case.second, SECOND_INDEX.get(self.case.second, 0))

    def write_node(self, at, keys, edges=None, fill=None):
        memory = self.machine.memory
        memory.write(at + NODE_LEN, 2, len(keys))
        for index, key in enumerate(keys):
            memory.write(at + NODE_KEYS + 8 * index, 8, key)
        for index in range(len(keys) + 1):
            if edges is not None:
                memory.write(at + NODE_EDGES + 8 * index, 8, edges[index])
        for index in range(len(keys), 11):
            memory.write(at + NODE_KEYS + 8 * index, 8, case_decoy(self.case.token) if fill is None else fill)
        return at

    def prepare(self, case):
        memory = self.machine.memory
        memory.reset(HEAP_USED)
        self.case = case
        self.events = []
        memory.write(CONTEXT + META_POINTER, 8, META)
        memory.write(CONTEXT + META_COUNT, 8, case.count)
        for row in range(min(case.count, 8)):
            memory.write(META + row * META_STRIDE, 8, case.token if row == case.index else DECOY + row)
        t = case.token
        small, large = t - 3, t + 3
        if case.tree == "none":
            memory.write(CONTEXT + TREE_ROOT, 8, 0)
        elif case.tree in ("root_miss", "root_hit"):
            keys = [small, t, large] if case.tree == "root_hit" else [small, large]
            memory.write(CONTEXT + TREE_ROOT, 8, self.write_node(NODES, keys))
            memory.write(CONTEXT + TREE_HEIGHT, 8, 0)
        elif case.tree in ("leaf_miss", "leaf_hit"):
            leaf = self.write_node(NODES + 0x100, [t - 2, t, t + 1] if case.tree == "leaf_hit" else [t - 2, t + 1])
            low = self.write_node(NODES + 0x200, [small - 9])
            root = self.write_node(NODES, [small, large], [low, leaf, low])
            memory.write(CONTEXT + TREE_ROOT, 8, root)
            memory.write(CONTEXT + TREE_HEIGHT, 8, 1)
        elif case.tree == "leaf_above":
            leaf = self.write_node(NODES + 0x100, [t - 5, t - 2], fill=0)
            low = self.write_node(NODES + 0x200, [small - 9], fill=0)
            root = self.write_node(NODES, [small - 1, small], [low, low, leaf], fill=0)
            memory.write(CONTEXT + TREE_ROOT, 8, root)
            memory.write(CONTEXT + TREE_HEIGHT, 8, 1)
        elif case.tree == "deep_above":
            leaf = self.write_node(NODES + 0x100, [t - 5, t - 2], fill=0)
            mid = self.write_node(NODES + 0x200, [t - 50, t - 20], [leaf, leaf, leaf], fill=0)
            root = self.write_node(NODES, [t - 100], [mid, mid], fill=0)
            memory.write(CONTEXT + TREE_ROOT, 8, root)
            memory.write(CONTEXT + TREE_HEIGHT, 8, 2)
        else:
            leaf = self.write_node(NODES + 0x100, [t - 2, t, t + 1] if case.tree == "deep_hit" else [t - 2, t + 1])
            mid = self.write_node(NODES + 0x200, [small, large], [leaf, leaf, leaf])
            root = self.write_node(NODES, [t + 100], [mid, leaf])
            memory.write(CONTEXT + TREE_ROOT, 8, root)
            memory.write(CONTEXT + TREE_HEIGHT, 8, 2)
        count1 = first_count(case.first)
        memory.write(CONTEXT + FIRST_COUNT, 8, count1)
        memory.write(CONTEXT + FIRST_ENTRIES, 8, FIRST_ROWS)
        hit_at = {"single_hit": 0, "multi_hit": 1, "multi_last": 2}.get(case.first)
        for row in range(count1):
            memory.write(FIRST_ROWS + FIRST_STRIDE * row + 8, 8, t if row == hit_at else t ^ 0x100)
            memory.write(FIRST_ROWS + FIRST_STRIDE * row + 0x10, 8, case.value if row == hit_at else DECOY)
        memory.write(CONTEXT + FIRST_HASHER, 8, HASH_KEYS[FIRST_HASHER][0])
        memory.write(CONTEXT + FIRST_HASHER + 8, 8, HASH_KEYS[FIRST_HASHER][1])
        count2 = second_count(case.second)
        memory.write(CONTEXT + SECOND_COUNT, 8, count2)
        memory.write(CONTEXT + SECOND_ENTRIES, 8, 0 if case.second == "multi_null" else SECOND_ROWS)
        hit2 = {"single_hit": 0, "multi_hit": 2}.get(case.second)
        for row in range(count2):
            memory.write(SECOND_ROWS + SECOND_STRIDE * row + SECOND_VALUE, 8, case.value if row == hit2 else case.value ^ 0x40)
        memory.write(CONTEXT + SECOND_HASHER, 8, HASH_KEYS[SECOND_HASHER][0])
        memory.write(CONTEXT + SECOND_HASHER + 8, 8, HASH_KEYS[SECOND_HASHER][1])

    def run_case(self, case):
        got = self.run_raw(case)
        if self.log is not None:
            self.log(case, got)
        return got

    def run_raw(self, case):
        self.prepare(case)
        machine = self.machine
        memory = machine.memory
        machine.xmm = [POISON | POISON << 64] * 16
        machine.xmm[0] = to_bits(case.p) | POISON << 64
        args = {RDI: OUT, R8: case.a, R9: case.b}
        if case.kind == "spot":
            entry = SPOT_GATE
            args.update({RSI: CONTEXT, RDX: case.index, RCX: UNUSED_MARK})
        else:
            entry = PERP_GATE
            args.update({RSI: UNUSED_MARK, RDX: UNUSED_MARK, RCX: USER_MARK})
        try:
            result = machine.run(entry, args)
        except Panicked as panic:
            location, one, two = panic.args[0]
            return ("panic", location, (one, two), tuple(self.events))
        if result != OUT:
            raise Halt("rax is not the out pointer")
        tag = memory.read(OUT, 2)
        payload = memory.read(OUT + 8, 8) if tag == TAG_BAND else None
        mark = bytes([STACK_MARK])
        if memory.bytes_at(OUT + 2, 6) != mark * 6 or memory.bytes_at(OUT + 16, 16) != mark * 16:
            raise Halt("result wrote more than its fields")
        if payload is None and memory.bytes_at(OUT + 8, 8) != mark * 8:
            raise Halt("result wrote an unexpected payload")
        return ("tag", tag, payload, tuple(self.events))


def case_decoy(token):
    return (token + 0x1000) | 1 << 40




def banner():
    return None


# ---- every path of the float decision, for all inputs ----

def show(value):
    return repr(value) if isinstance(value, float) else value


class Walker:
    """Symbolic run from the divide to the join. A compare forks only at its branch."""

    def __init__(self, image, patches=None):
        self.image = image
        self.machine = Machine(image, patches)
        self.out = RBX
        self.start = {0: "A", 2: "B"}

    def constant(self, operand, size):
        if operand[1] is not None or operand[2] is not None:
            raise EvidenceError("not a constant operand: %r" % (operand,))
        return bytes(self.image.blob[self.image.offset(operand[4]):self.image.offset(operand[4]) + size])

    def scalar(self, regs, operand):
        if operand[0] == "x":
            return regs[operand[1]]
        if operand[1] == RSP and operand[4] == 8:
            return "P"
        return struct.unpack("<d", self.constant(operand, 8))[0]

    def paths(self, start, join):
        leaves = []
        self.walk(start, join, dict(self.start), (), None, None, leaves, 64)
        return leaves

    def walk(self, pc, join, regs, conditions, compare, tag, leaves, fuel):
        regs = dict(regs)
        while True:
            fuel -= 1
            if fuel < 0:
                raise EvidenceError("walk did not reach the join")
            if pc == join:
                leaves.append((conditions, tag[0], tag[1]))
                return
            row = decode(self.machine.read_code, pc)
            op = row.op
            if op == "divsd" or op == "addsd" or op == "subsd" or op == "mulsd":
                sign = {"divsd": "/", "addsd": "+", "subsd": "-", "mulsd": "*"}[op]
                regs[row.a[1]] = "(%s%s%s)" % (show(regs[row.a[1]]), sign, show(self.scalar(regs, row.b)))
            elif op == "movx":
                if row.b[0] == "x":
                    regs[row.a[1]] = regs[row.b[1]]
                elif self.constant(row.b, 16) == ABS_MASK:
                    regs[row.a[1]] = "MASK"
                else:
                    raise EvidenceError("unknown vector constant at %#x" % pc)
            elif op == "andpd":
                if regs[row.a[1]] != "MASK":
                    raise EvidenceError("and without the sign mask at %#x" % pc)
                regs[row.a[1]] = "abs(%s)" % show(self.scalar(regs, row.b))
            elif op == "xorps":
                if row.a != row.b:
                    raise EvidenceError("xor of two registers at %#x" % pc)
                regs[row.a[1]] = 0.0
            elif op == "movsd":
                if row.a[0] == "x":
                    regs[row.a[1]] = self.scalar(regs, row.b)
                elif row.a[1] == self.out and row.a[4] == 8:
                    tag = (tag[0], show(regs[row.b[1]]))
                else:
                    raise EvidenceError("unexpected store at %#x" % pc)
            elif op == "ucomisd":
                compare = (show(self.scalar(regs, row.a)), show(self.scalar(regs, row.b)))
            elif op == "jcc":
                sign = {7: ">", 6: "<=!", 3: ">="}.get(row.cc)
                if sign is None or compare is None:
                    raise EvidenceError("unexpected branch at %#x" % pc)
                if row.cc == 6:
                    holds = "%s>%s" % compare
                    self.walk(row.next, join, regs, conditions + (holds,), None, tag, leaves, fuel)
                    conditions, pc, compare = conditions + ("!(%s)" % holds,), row.target, None
                    continue
                holds = "%s%s%s" % (compare[0], sign, compare[1])
                self.walk(row.target, join, regs, conditions + (holds,), None, tag, leaves, fuel)
                conditions, pc, compare = conditions + ("!(%s)" % holds,), row.next, None
                continue
            elif op == "mov" and row.a == ("m", self.out, None, 1, 0, False) and row.b[0] == "i" and row.width == 2:
                tag = (row.b[1], "")
            elif op == "jmp":
                pc = row.target
                continue
            else:
                raise EvidenceError("instruction outside the decision at %#x: %s" % (pc, op))
            pc = row.next


RATIO = "((A/B)+-1.0)"
UPPER = "((1.0/(1.0-P))+-1.0)"
WITHIN = "P>abs(%s)" % RATIO
BELOW_ONE = "1.0>P"
ABOVE = "%s>0.0" % RATIO
INSIDE = "%s>=%s" % (UPPER, RATIO)
FAIL = (TAG_BAND, "(P*100.0)")
OK_ROW = (TAG_OK, "")


def expected_paths():
    no = "!(%s)"
    return sorted([
        ((WITHIN,),) + OK_ROW,
        ((no % WITHIN, no % BELOW_ONE),) + FAIL,
        ((no % WITHIN, BELOW_ONE, no % ABOVE),) + FAIL,
        ((no % WITHIN, BELOW_ONE, ABOVE, INSIDE),) + OK_ROW,
        ((no % WITHIN, BELOW_ONE, ABOVE, no % INSIDE),) + FAIL,
    ])


def conversion_rows(image, patches, entry):
    """The rows from the first u64 move to the divide, with their rodata operands."""
    machine = Machine(image, patches)
    rows = []
    pc = entry
    while True:
        row = decode(machine.read_code, pc)
        if row.op == "divsd":
            return rows, pc
        if row.op == "movq" or rows:
            rows.append(row)
        pc = row.next
        if pc > entry + 0x100:
            raise EvidenceError("no divide near %#x" % entry)


def check_conversion(image, patches, entry):
    rows, divide = conversion_rows(image, patches, entry)
    if tuple(row.op for row in rows) != CONVERT_OPS:
        raise EvidenceError("conversion shape changed at %#x" % entry)
    walker = Walker(image, patches)
    exponents = walker.constant(rows[1].b, 8)
    offsets = walker.constant(rows[3].b, 16)
    if exponents != CONVERT_CONSTANTS["exponents"] or offsets != CONVERT_CONSTANTS["offsets"]:
        raise EvidenceError("conversion constants changed at %#x" % entry)
    return divide



def prove_paths(image, patches=None):
    rows = []
    for name, out, start in (("spot", RDI, {4: "A", 2: "B", 0: "P"}), ("perp", RBX, {0: "A", 2: "B"})):
        entry = CONVERT_START[name]
        divide = check_conversion(image, patches, entry)
        walker = Walker(image, patches)
        walker.out, walker.start = out, start
        got = sorted(walker.paths(divide, JOIN[name]))
        if got != expected_paths():
            raise EvidenceError("%s paths differ: %r" % (name, got))
        rows.extend((name, "%#x" % divide, index + 1, " & ".join(conds), "%#x" % tag, payload) for index, (conds, tag, payload) in enumerate(got))
    return rows


# ---- vectors ----

GRID_U64 = (0, 1, 2, 3, 5, 10, 999, 1000, 1001, 10 ** 6, 10 ** 8, 2 ** 31, 2 ** 32 - 1, 2 ** 32, 2 ** 32 + 1, 2 ** 52 + 1, 2 ** 53 - 1, 2 ** 53, 2 ** 53 + 1, 2 ** 54 + 2, 10 ** 15,
            2 ** 63 - 1, 2 ** 63, 2 ** 63 + 1025, 2 ** 64 - 1025, 2 ** 64 - 1)
GRID_P = (-math.inf, -1.0, -0.0, 0.0, 5e-324, 1e-300, VOTE_LOW, 0.25, 0.5, 0.8, VOTE_HIGH, 0.9999999999999999, 1.0, 1.0000000000000002, 2.0, math.inf, math.nan)
CAP_EDGES = (0, 1, CAP - 1, CAP, CAP + 1, 99999999, 100000000, 2 ** 63, 2 ** 64 - 1)


def lcg(seed):
    state = seed
    while True:
        state = (state * 0x5851F42D4C957F2D + 0x14057B7EF767814F) & MASK[8]
        yield state >> 11 ^ state


def named_cases():
    rows = [
        ("spot_inside", Case()),
        ("spot_equal_ref", Case(a=7, b=7, p=0.2)),
        ("spot_above", Case(a=301, b=100, p=0.5)),
        ("spot_below", Case(a=49, b=100, p=0.5)),
        ("spot_lower_edge_strict", Case(a=50, b=100, p=0.5)),
        ("spot_upper_edge_inclusive", Case(a=200, b=100, p=0.5)),
        ("spot_upper_past_edge", Case(a=201, b=100, p=0.5)),
        ("spot_zero_ref", Case(a=1, b=0, p=0.5)),
        ("spot_zero_both", Case(a=0, b=0, p=0.5)),
        ("spot_nan_distance", Case(a=100, b=100, p=math.nan)),
        ("spot_distance_one", Case(a=200, b=100, p=1.0)),
        ("spot_distance_one_below", Case(a=199, b=100, p=1.0)),
        ("spot_distance_two", Case(a=299, b=100, p=2.0)),
        ("spot_bound_panic", Case(index=3, count=3)),
        ("spot_bound_panic_high", Case(index=9, count=3, tree="root_hit")),
        ("perp_inside", Case(kind="perp")),
        ("perp_exempt_far", Case(kind="perp", exempt=1, a=10 ** 9, b=1, p=0.2)),
        ("perp_exempt_any_byte", Case(kind="perp", exempt=0x81, a=10 ** 9, b=1, p=0.2)),
        ("perp_exempt_high_bits_only", Case(kind="perp", exempt=0x100, a=10 ** 9, b=1, p=0.2)),
        ("perp_above", Case(kind="perp", a=301, b=100, p=0.5)),
        ("perp_lower_edge_strict", Case(kind="perp", a=50, b=100, p=0.5)),
        ("perp_upper_edge_inclusive", Case(kind="perp", a=200, b=100, p=0.5)),
        ("perp_zero_ref", Case(kind="perp", a=1, b=0, p=0.5)),
        ("perp_nan_distance", Case(kind="perp", p=math.nan)),
    ]
    for tree in TREES:
        rows.append(("tree_" + tree, Case(tree=tree, first="single_hit", second="single_hit", a=5)))
    for first in FIRSTS:
        rows.append(("first_" + first, Case(first=first, second="single_hit", a=5)))
    for second in SECONDS:
        rows.append(("second_" + second, Case(first="single_hit", second=second, a=5)))
    return rows


def chain_cases():
    rows = []
    for tree in TREES:
        for first in FIRSTS:
            for second in SECONDS:
                for a in (0, CAP, CAP + 1):
                    rows.append(Case(tree=tree, first=first, second=second, a=a, b=1000, p=0.5))
    for a in CAP_EDGES:
        rows.append(Case(first="multi_hit", second="multi_hit", a=a))
        rows.append(Case(first="single_hit", second="single_hit", a=a))
    for token in (200, 1000, 2 ** 63, 2 ** 64 - 200):
        rows.append(Case(token=token, tree="leaf_hit"))
        rows.append(Case(token=token, tree="deep_miss", first="single_hit", second="single_hit"))
    return rows


def grid_cases(values=GRID_U64, distances=GRID_P):
    rows = []
    for a in values:
        for b in values:
            for p in distances:
                rows.append(Case(a=a, b=b, p=p))
                rows.append(Case(kind="perp", a=a, b=b, p=p))
    return rows


def random_cases(count, seed=0x9E3779B97F4A7C15):
    source = lcg(seed)
    rows = []
    for _ in range(count):
        b = next(source) >> (next(source) % 64)
        kind = next(source) % 3
        if kind == 0:
            a = next(source) >> (next(source) % 64)
        else:
            a = int(b * (0.1 + (next(source) % 1000) / 200.0)) & MASK[8]
        p = VOTE_LOW + (VOTE_HIGH - VOTE_LOW) * (next(source) % 10 ** 6) / 10 ** 6
        rows.append(Case(kind="perp" if next(source) & 1 else "spot", a=a, b=b, p=p))
    return rows


# ---- band edges, by binary search on a monotone ratio, then real bytes ----

EDGE_REFERENCES = (1, 2, 5, 10, 999, 10 ** 5, 10 ** 8, 123456789, 10 ** 12, 2 ** 53 + 2, 10 ** 18)
EDGE_DISTANCES = (VOTE_LOW, 0.25, 0.5, 0.75, 0.8, 0.9, 0.95, VOTE_HIGH)

def band_edges(b, p):
    """The admitted set is -p < ratio <= upper; ratio never falls as a grows, so it is one interval."""
    if not band_admits(b, b, p):
        raise EvidenceError("reference outside its own band")
    low, high = 0, b
    if band_admits(0, b, p):
        high = 0
    while high - low > 1:
        middle = (low + high) // 2
        if band_admits(middle, b, p):
            high = middle
        else:
            low = middle
    first = high
    low, high = b, MASK[8]
    if band_admits(high, b, p):
        low = high
    while high - low > 1:
        middle = (low + high) // 2
        if band_admits(middle, b, p):
            low = middle
        else:
            high = middle
    return first, low


def exact_edges(b, p):
    """Real-number edges of (1 - p) b < a <= b / (1 - p), with the stored double as p."""
    keep = 1 - fractions.Fraction(p)
    return int(b * keep) + 1, int(b / keep)


def edge_rows(harness):
    rows, runs = [], 0
    for b in EDGE_REFERENCES:
        for p in EDGE_DISTANCES:
            upper = 1.0 / (1.0 - p) - 1.0
            if not upper >= p:
                raise EvidenceError("upper bound below distance at %r" % p)
            first, last = band_edges(b, p)
            exact_first, exact_last = exact_edges(b, p)
            for kind in ("spot", "perp"):
                for a, want in ((first - 1, TAG_BAND), (first, TAG_OK), (last, TAG_OK), (last + 1, TAG_BAND)):
                    if a < 0 or a > MASK[8]:
                        continue
                    got = harness.run_case(Case(kind=kind, a=a, b=b, p=p))
                    runs += 1
                    if got[1] != want or (want == TAG_BAND and got[2] != to_bits(p * SCALE)):
                        raise EvidenceError("edge %d %r %d: %r" % (b, p, a, got))
            rows.append((b, repr(p), first, last, exact_first, exact_last, first - exact_first, last - exact_last))
    return rows, runs


# ---- byte census ----

def tag_writes(image, tag):
    base, text = image.text_bytes()
    word = re.escape(struct.pack("<H", tag))
    shapes = rb"\x66(?:\x41)?\xc7[\x00-\xbf]" + word + rb"|\x66(?:\x41)?\xc7[\x40-\x7f][\x00-\xff]" + word
    return sorted(base + match.start() for match in re.finditer(shapes, text))


def call_rows(image):
    """Callers of each gate: direct calls and indirect calls through the pointer slot that holds it."""
    base, text = image.text_bytes()
    relative = image.relative()
    slots = {}
    for slot, target in relative.items():
        if target in (SPOT_GATE, PERP_GATE):
            slots[slot] = "spot" if target == SPOT_GATE else "perp"
    rows = []
    for gate, entry in (("spot", SPOT_GATE), ("perp", PERP_GATE)):
        at = text.find(b"\xe8")
        while 0 <= at:
            if base + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == entry:
                rows.append((gate, "direct", base + at, entry))
            at = text.find(b"\xe8", at + 1)
    at = text.find(b"\xff\x15")
    while 0 <= at:
        slot = base + at + 6 + struct.unpack_from("<i", text, at + 2)[0]
        if slot in slots:
            rows.append((slots[slot], "slot %#x" % slot, base + at, relative[slot]))
        at = text.find(b"\xff\x15", at + 1)
    return sorted(rows, key=lambda row: (row[0], row[2]))


def compact_text(image, at):
    """A compact format run: length byte, text, 0xc0 for an argument, until a zero byte."""
    blob = image.blob
    pos = image.offset(at)
    out = ""
    while blob[pos]:
        if blob[pos] == 0xC0:
            out += "{}"
            pos += 1
            continue
        out += bytes(blob[pos + 1:pos + 1 + blob[pos]]).decode("ascii")
        pos += 1 + blob[pos]
    return out


def display_rows(image):
    """Display arms of three status words, from the jump table at TAG_TABLE."""
    blob = image.blob
    table = image.offset(TAG_TABLE)
    rows = []
    for tag in (TAG_BAND, TAG_LARGE, TAG_INVALID):
        arm = TAG_TABLE + struct.unpack_from("<i", blob, table + 4 * tag)[0]
        window = bytes(blob[image.offset(arm):image.offset(arm) + 0x30])
        lea = re.search(rb"\x48\x8d[\x35\x15]", window)
        if lea is None:
            raise EvidenceError("no text pointer in the arm of %#x" % tag)
        at = lea.start()
        target = arm + at + 7 + struct.unpack_from("<i", window, at + 3)[0]
        if tag == TAG_BAND:
            rows.append((tag, arm, "%#x" % target, compact_text(image, target)))
            continue
        length = window[window.find(b"\xba", at) + 1]
        rows.append((tag, arm, "%#x" % target, bytes(blob[image.offset(target):image.offset(target) + length]).decode("ascii")))
    return rows


def panic_rows(image):
    relative = image.relative()
    rows = []
    for name, record in (("meta bound", BOUNDS_META), ("map index", BOUNDS_INDEX)):
        size, line, column = struct.unpack_from("<QII", image.blob, image.offset(record) + 8)
        rows.append((name, record, size, line, column))
    return rows


def targets(image):
    rows = []
    for name, start in (("spot gate", SPOT_GATE), ("perp gate", PERP_GATE)):
        low, high = image.exact_fde(start)
        rows.append((name, low, high, high - low, len(decode_range(image, low, high))))
    return rows


# ---- mutation controls ----

EXPECTED_SURVIVORS = {}


def displacement_at(row, data):
    operand = row.a if row.a and row.a[0] == "m" else row.b if row.b and row.b[0] == "m" else None
    if operand is None or operand[5] or operand[1] is None or operand[4] == 0:
        return None
    end = row.size - (row.imm_size or 0)
    value = operand[4]
    if -128 <= value < 128 and data[end - 1] == value & 0xFF:
        return end - 1
    if data[end - 4:end] == struct.pack("<i", value):
        return end - 4
    return None


def mutation_targets(image, seen):
    edits = []
    for start in (SPOT_GATE, PERP_GATE):
        low, high = image.exact_fde(start)
        for row in decode_range(image, low, high):
            if row.va not in seen or row.rip_at is not None:
                continue
            data = image.blob[image.offset(row.va):image.offset(row.va) + row.size]
            if row.op == "jcc":
                at = row.size - 5 if row.size >= 6 else 0
                edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
                continue
            if row.imm_at is not None and row.op not in ("call", "jmp"):
                edits.append((row.va, "immediate", {row.va + row.imm_at: data[row.imm_at] ^ 1}))
            if row.op in ("shl", "shr") and row.imm_at is None:
                edits.append((row.va, "shift", {row.va + row.size - 1: data[row.size - 1] ^ 8}))
            at = displacement_at(row, data)
            if at is not None:
                edits.append((row.va, "displacement", {row.va + at: data[at] ^ 8}))
    return edits


def first_failure(harness, sets):
    for name, case in sets:
        try:
            got = harness.run_case(case)
        except (Halt, EvidenceError, KeyError, IndexError, ValueError, OverflowError) as error:
            return "%s: %s" % (name, type(error).__name__)
        if got != spec(case):
            return "%s: differs" % name
    return None


def cap_sets():
    rows = [("cap", Case(first="multi_hit", second="multi_hit", a=a)) for a in CAP_EDGES]
    rows += [("above", Case(tree=tree, first="single_hit", second="single_hit", a=5)) for tree in ("leaf_above", "deep_above", "leaf_miss", "deep_miss")]
    rows += [("above", Case(tree=tree, first="single_hit", second="single_hit", a=5, token=token)) for tree in ("leaf_above", "deep_above") for token in (9, 11, 500)]
    return rows


def run_mutants(image, sets, seen):
    rows = []
    for va, kind, patch in mutation_targets(image, seen):
        harness = Harness(image, patch)
        harness.machine.step_limit = MUTANT_STEP_LIMIT
        reason = first_failure(harness, sets)
        if reason is None:
            rows.append((va, kind, "survived", EXPECTED_SURVIVORS.get((va, kind), "")))
        else:
            rows.append((va, kind, "killed", reason))
    survivors = sorted({(row[0], row[1]) for row in rows if row[2] == "survived"})
    if survivors != sorted(EXPECTED_SURVIVORS):
        raise EvidenceError("survivor list changed: %s" % " ".join("%#x/%s" % row for row in survivors))
    return rows


# ---- wrong implementations and corrupted constants ----

def with_band(admits):
    def wrong(case):
        saved = globals()["band_admits"]
        globals()["band_admits"] = admits
        try:
            return spec(case)
        finally:
            globals()["band_admits"] = saved
    return wrong


def with_changes(**names):
    def wrong(case):
        saved = {name: globals()[name] for name in names}
        globals().update(names)
        try:
            return spec(case)
        finally:
            globals().update(saved)
    return wrong


def edited_case(case, **changes):
    clone = Case(**vars(case))
    for key, value in changes.items():
        setattr(clone, key, value)
    return clone


def closed_lower(a, b, p):
    return abs(band_ratio(a, b)) <= p or band_admits_true(a, b, p)


def open_upper(a, b, p):
    ratio = band_ratio(a, b)
    return abs(ratio) < p or (p < 1.0 and ratio > 0.0 and 1.0 / (1.0 - p) - 1.0 > ratio)


def no_upper(a, b, p):
    return abs(band_ratio(a, b)) < p


def always_upper(a, b, p):
    ratio = band_ratio(a, b)
    return abs(ratio) < p or (ratio > 0.0 and (math.inf if p == 1.0 else 1.0 / (1.0 - p) - 1.0) >= ratio)


def symmetric(a, b, p):
    ratio = band_ratio(a, b)
    return abs(ratio) < p or (p < 1.0 and ratio > 0.0 and ratio <= p)


def difference_band(a, b, p):
    return abs(float(a) - float(b)) < p * float(b)


def mult_ratio(a, b, p):
    return float(b) * (1.0 - p) < float(a) <= float(b) * (1.0 + p)


band_admits_true = band_admits


def swap_args(case):
    return spec(edited_case(case, a=case.b, b=case.a))


def ignore_tree(case):
    return spec(edited_case(case, tree="none"))


def ignore_second(case):
    return spec(edited_case(case, second="single_hit" if case.first != "none" else "none"))


def ignore_first_miss(case):
    return spec(edited_case(case, first="multi_hit" if case.first == "multi_miss" else case.first))


def ignore_exempt(case):
    return spec(edited_case(case, exempt=0))


def band_for_cap(case):
    return spec(edited_case(case, a=min(case.a, CAP)))


WRONG_SPECS = (
    ("band lower edge closed", with_band(closed_lower)),
    ("band upper edge open", with_band(open_upper)),
    ("band without upper branch", with_band(no_upper)),
    ("band upper branch for p >= 1", with_band(always_upper)),
    ("band mirrored upper edge", with_band(symmetric)),
    ("band as absolute difference", with_band(difference_band)),
    ("band as multiplicative interval", with_band(mult_ratio)),
    ("cap one higher", with_changes(CAP=CAP + 1)),
    ("cap one lower", with_changes(CAP=CAP - 1)),
    ("cap at 1e8", with_changes(CAP=10 ** 8)),
    ("payload scale 10", with_changes(SCALE=10.0)),
    ("payload scale 1", with_changes(SCALE=1.0)),
    ("status ok and invalid exchanged", with_changes(TAG_OK=TAG_INVALID, TAG_INVALID=TAG_OK)),
    ("status large and invalid exchanged", with_changes(TAG_LARGE=TAG_INVALID, TAG_INVALID=TAG_LARGE)),
    ("band status as large", with_changes(TAG_BAND=TAG_LARGE)),
    ("price and reference swapped", swap_args),
    ("tree set ignored", ignore_tree),
    ("second map ignored", ignore_second),
    ("first map multi miss treated as hit", ignore_first_miss),
    ("perp exemption never taken", ignore_exempt),
    ("cap applied to the band path", band_for_cap),
)


def wrong_rows(harness, cases):
    rows = []
    for name, wrong in WRONG_SPECS:
        found = None
        for index, case in enumerate(cases):
            if harness.run_case(case) != wrong(case):
                found = index
                break
        rows.append((name, "detected" if found is not None else "missed", -1 if found is None else found))
    return rows


CONSTANT_CORRUPTIONS = (
    ("exponent pair", 0x451210, (0, 7)), ("offset pair", 0x450170, (0, 7)), ("abs mask", 0x450180, (6, 7)), ("one", 0x4592B0, (0, 7)),
    ("minus one", 0x458DC8, (0, 7)), ("hundred", 0x459498, (0, 7)),
)


def constant_rows(image, cases):
    rows = []
    for name, va, positions in CONSTANT_CORRUPTIONS:
        for byte in positions:
            clone = copy.copy(image)
            data = bytearray(image.blob)
            data[image.offset(va) + byte] ^= 0x10
            clone.blob = bytes(data)
            del data
            reason = first_failure(Harness(clone), [("case", case) for case in cases])
            rows.append(("%s byte %d" % (name, byte), "detected" if reason else "missed", reason or ""))
    return rows


def input_rows(image):
    rows = []
    for name, check in (("digest of zeros", lambda: load_image(expected="0" * 64)), ("unknown case field", lambda: Case(bogus=1)),
                        ("address outside sections", lambda: image.offset(0x7FFFFFFFFF)), ("gate start plus one", lambda: image.exact_fde(SPOT_GATE + 1)),
                        ("nobits address", lambda: image.offset(image.named[".bss"]["address"] + 1))):
        try:
            check()
            rows.append((name, "missed", ""))
        except (EvidenceError, ValueError) as error:
            rows.append((name, "detected", type(error).__name__))
    return rows


# ---- analysis ----


def named_cases_only(named):
    return [case for _, case in named]


def run_group(harness, group, rows, counts):
    total = 0
    for case in rows:
        got = harness.run_case(case)
        want = spec(case)
        if got != want:
            raise EvidenceError("%s %r: %r != %r" % (group, vars(case), got, want))
        counts["panic" if got[0] == "panic" else "%#x" % got[1]] += 1
        total += 1
    return total


def result_word(got):
    if got[0] == "panic":
        return "panic %#x %d %d" % (got[1], got[2][0], got[2][1])
    return "%#x" % got[1] + ("" if got[2] is None else " %#x" % got[2])


class Recorder:
    """Hashes every real run and keeps the rows of three listed groups."""

    def __init__(self):
        self.digest = hashlib.sha256()
        self.group = "named"
        self.rows = {"chain": [], "grid": [], "edge": []}
        self.counter = 0

    def __call__(self, case, got):
        line = "%s\t%s\t%d\t%d\t%r\t%d\t%s\t%s\t%s\t%#x\t%s\t%s" % (self.group, case.kind, case.a, case.b, case.p, case.token, case.tree, case.first, case.second,
                                                               case.exempt, result_word(got), ",".join(got[3]))
        self.digest.update(line.encode("ascii") + b"\n")
        self.counter += 1
        if self.group == "chain":
            self.rows["chain"].append((case.tree, case.first, case.second, case.a, case.token, case.index, case.count, result_word(got), ",".join(got[3])))
        elif self.group == "grid" and self.counter % 5 == 0:
            self.rows["grid"].append((case.kind, case.a, case.b, repr(case.p), result_word(got)))
        elif self.group == "edge":
            self.rows["edge"].append((case.kind, case.b, repr(case.p), case.a, result_word(got)))


def analyse(image, full=True, vectors=3000, grid_step=2):
    if type(full) is not bool or type(vectors) is not int or vectors < 0 or type(grid_step) is not int or grid_step < 1 or type(getattr(image, "blob", None)) is not bytes or type(getattr(image, "mapped", None)) is not list:
        raise ValueError("analyse requires an exact image, bool full and non-negative int vectors/grid_step")
    harness = Harness(image)
    recorder = Recorder()
    harness.log = recorder
    named = named_cases()
    counts = collections.Counter()
    outcomes = []
    for name, case in named:
        got = harness.run_case(case)
        want = spec(case)
        if got != want:
            raise EvidenceError("%s: %r != %r" % (name, got, want))
        counts["panic" if got[0] == "panic" else "%#x" % got[1]] += 1
        outcomes.append((name, case.kind, got[0], "%#x" % got[1], "" if got[2] is None else got[2] if isinstance(got[2], tuple) else "%#x" % got[2], ",".join(got[3])))
    chains = chain_cases()
    grids = grid_cases(GRID_U64[::grid_step], GRID_P)
    randoms = random_cases(vectors)
    totals = {"named": len(named)}
    for group, rows in (("chain", chains), ("grid", grids), ("random", randoms)):
        recorder.group = group
        totals[group] = run_group(harness, group, rows, counts)
    recorder.group = "edge"
    edges, edge_runs = edge_rows(harness)
    harness.log = None
    seen = set(harness.machine.seen)
    calls = call_rows(image)
    result = {
        "targets": targets(image), "paths": prove_paths(image), "totals": totals, "edge_runs": edge_runs, "edges": edges, "counts": counts,
        "outcomes": outcomes, "runs": recorder.rows, "digest": recorder.digest.hexdigest(), "calls": calls, "display": display_rows(image), "panics": panic_rows(image),
        "tags": {"%#x" % TAG_BAND: ["%#x" % va for va in tag_writes(image, TAG_BAND)]},
    }
    probe = named_cases_only(named) + chains[::13] + grids[::97]
    result["wrong"] = wrong_rows(harness, probe)
    result["constants"] = constant_rows(image, [case for _, case in named] + grids[::211])
    result["inputs"] = input_rows(image)
    if full:
        short = [("grid", case) for case in grid_cases(GRID_U64[::4], GRID_P[::2])]
        result["mutations"] = run_mutants(image, named + [("chain", case) for case in chains[::7]] + short[:150] + cap_sets(), seen)
    return result


def _exact_result(result):
    row_keys = ("targets", "paths", "edges", "outcomes", "calls", "display", "panics", "wrong", "constants", "inputs")
    if type(result) is not dict or any(key not in result for key in row_keys + ("runs", "totals", "counts", "edge_runs", "digest", "tags")):
        raise ValueError("render requires an exact result dict")
    def exact_cell(cell):
        return type(cell) in (str, int, float, bool, type(None)) or (type(cell) in (list, tuple) and all(exact_cell(item) for item in cell))
    def exact_rows(rows):
        return type(rows) in (list, tuple) and all(type(row) in (list, tuple) and all(exact_cell(cell) for cell in row) for row in rows)
    if any(not exact_rows(result[key]) for key in row_keys) or ("mutations" in result and not exact_rows(result["mutations"])):
        raise ValueError("render requires exact result rows")
    runs = result["runs"]
    if type(runs) is not dict or any(key not in runs or not exact_rows(runs[key]) for key in ("chain", "grid", "edge")):
        raise ValueError("render requires exact run rows")
    if any(not isinstance(result[key], dict) or any(type(name) is not str or type(count) is not int or count < 0 for name, count in result[key].items()) for key in ("totals", "counts")):
        raise ValueError("render requires exact totals/counts maps")
    if type(result["edge_runs"]) is not int or result["edge_runs"] < 0 or type(result["digest"]) is not str or type(result["tags"]) is not dict or any(type(name) is not str or type(values) not in (list, tuple) or any(type(value) is not str for value in values) for name, values in result["tags"].items()):
        raise ValueError("render requires exact edge_runs/digest/tags")
    try:
        result["digest"].encode("ascii")
        def encode_cell(cell):
            if type(cell) is str:
                cell.encode("ascii")
            elif type(cell) in (list, tuple):
                for item in cell:
                    encode_cell(item)
        for key in row_keys + (("mutations",) if "mutations" in result else ()):
            for row in result[key]:
                for cell in row:
                    encode_cell(cell)
        for rows in runs.values():
            for row in rows:
                for cell in row:
                    encode_cell(cell)
        for name in list(result["totals"]) + list(result["counts"]) + list(result["tags"]):
            name.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("render requires ASCII-encodable result text")


def render(result):
    _exact_result(result)
    files = {}

    def tsv(name, header, rows):
        lines = ["\t".join(header)] + ["\t".join(str(cell) for cell in row) for row in rows]
        files[name] = "\n".join(lines) + "\n"

    tsv("targets.tsv", ("name", "fde_start", "fde_end", "bytes", "instructions"), [(a, "%#x" % b, "%#x" % c, d, e) for a, b, c, d, e in result["targets"]])
    tsv("paths.tsv", ("gate", "divide_at", "path", "conditions", "tag", "payload"), result["paths"])
    tsv("band-edges.tsv", ("b", "p", "first_admitted", "last_admitted", "exact_first", "exact_last", "first_minus_exact", "last_minus_exact"), result["edges"])
    tsv("outcomes.tsv", ("case", "gate", "kind", "tag_or_location", "payload", "calls"), result["outcomes"])
    tsv("callers.tsv", ("gate", "form", "site", "target"), [(a, b, "%#x" % c, "%#x" % d) for a, b, c, d in result["calls"]])
    tsv("status-texts.tsv", ("tag", "arm", "text_at", "text"), [("%#x" % a, "%#x" % b, c, d) for a, b, c, d in result["display"]])
    tsv("panic-records.tsv", ("name", "record", "path_length", "line", "column"), [(a, "%#x" % b, c, d, e) for a, b, c, d, e in result["panics"]])
    if "mutations" in result:
        tsv("mutations.tsv", ("address", "kind", "outcome", "detail"), [("%#x" % va, kind, outcome, detail) for va, kind, outcome, detail in result["mutations"]])
    tsv("chain-runs.tsv", ("tree", "first_map", "second_map", "a", "token", "index", "count", "result", "calls"), result["runs"]["chain"])
    tsv("grid-runs.tsv", ("gate", "a", "b", "p", "result"), result["runs"]["grid"])
    tsv("edge-runs.tsv", ("gate", "b", "p", "a", "result"), result["runs"]["edge"])
    tsv("wrong-implementations.tsv", ("implementation", "outcome", "first_case_index"), result["wrong"])
    tsv("corrupted-constants.tsv", ("constant", "outcome", "reason"), result["constants"])
    tsv("rejected-inputs.tsv", ("input", "outcome", "error"), result["inputs"])
    totals = result["totals"]
    cases = sum(totals.values()) + result["edge_runs"]
    summary = {
        "binary": "artifacts/node/115/hl-node", "sha256": SHA256, "cases": cases, "case_groups": dict(sorted(totals.items())), "edge_runs": result["edge_runs"],
        "runs_per_outcome": dict(sorted(result["counts"].items())), "paths_per_gate": len(expected_paths()),
        "tag_writes": result["tags"], "cap": CAP, "run_digest": result["digest"],
        "run_digest_note": "sha256 over one line per real run in order: group, gate, a, b, p, token, tree, first, second, exempt, result, calls; the tsv run files list the chain runs, every fifth grid run and the edge runs",
        "rule": "with r = float(a)/float(b) - 1: admitted when p > |r|, or p < 1 and r > 0 and 1/(1-p) - 1 >= r",
        "chain_rule": "token in tree set: 0x195; absent from first map: band; present: second map miss 0x195, else a <= 99999000 ? 0x1a2 : 0x100",
    }
    killed = survived = 0
    if "mutations" in result:
        rows = result["mutations"]
        killed = sum(1 for r in rows if r[2] == "killed")
        survived = sum(1 for r in rows if r[2] == "survived")
        summary["mutations"] = {"total": len(rows), "killed": killed, "survived": survived}
    files["evidence.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    extra = result["wrong"] + result["constants"] + result["inputs"]
    detected = killed + sum(1 for row in extra if row[1] == "detected")
    summary["controls"] = {"mutants": killed, "wrong_implementations": len(result["wrong"]), "corrupted_constants": len(result["constants"]), "rejected_inputs": len(result["inputs"]), "equivalent_survivors": survived}
    files["evidence.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    files["measure.json"] = json.dumps({"cases": cases, "negative_controls": killed + len(extra), "negative_detected": detected}, indent=1, sort_keys=True) + "\n"
    return files


def main(argv=None):
    if argv is not None and (type(argv) not in (list, tuple) or any(type(arg) is not str for arg in argv)):
        raise ValueError("main requires an exact argv list of strings")
    if argv is not None:
        try:
            for arg in argv:
                arg.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("main requires an exact argv list of strings")
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    image = load_image()
    result = analyse(image)
    files = render(result)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (args.out / name).write_text(text, encoding="ascii", newline="\n")
    print(json.dumps({"files": sorted(files), "cases": json.loads(files["measure.json"])["cases"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
