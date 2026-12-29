#!/usr/bin/env python3
"""Reconstruct the node #115 snapshot member queries: the key stored for an address, the address stored for a key, and the ring key search.

The queries 0x36ca5b0 (address to key) and 0x36ca940 (key to address), the ring key search 0x4559a60, the ring epoch search 0x4551810,
the B-tree iterator step 0x37c5530 and the status drop 0x36dae30 run as real bytes in an interpreter inside this tool. The memcmp GOT slot
and the allocator and panic slots are checked stubs. A separately written rule list predicts the status word, the payload and every
status drop. No disassembler output is parsed and the binary is never executed. Standard library only.

    python3 tools/staking_snapshot_members115.py --out <dir>
"""
import argparse
import bisect
import collections
import hashlib
import itertools
import json
import math
import multiprocessing
import pathlib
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
STACK_SIZE = 0x10000
HEAP_BASE = 0x600000000
HEAP_SIZE = 0x400000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 200000
MUTANT_STEP_LIMIT = 120000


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


def fdiv(left, right):
    if right == 0:
        if left != left:
            return left + left
        if left == 0:  # the CPU's default NaN is negative
            return -math.nan
        return math.copysign(math.inf, math.copysign(1.0, left) * math.copysign(1.0, right))
    return left / right


def to_float(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def to_bits(value):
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
SHIFTS = {0: "rol", 1: "ror", 4: "shl", 5: "shr", 7: "sar"}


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
        elif byte == 0xF0:
            pass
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
            if op != "mov" and any(operand and operand[0] == "r" and 4 <= operand[1] <= 7 for operand in (a, b)):
                raise EvidenceError("high byte register at %#x" % va)
            if a and a[0] == "r" and 4 <= a[1] <= 7:
                a = ("h", a[1] - 4)
            if b and b[0] == "r" and 4 <= b[1] <= 7:
                b = ("h", b[1] - 4)

        def fix(operand):
            if operand and operand[0] == "m" and operand[5]:
                return ("m", None, None, 1, va + size + operand[4], False)
            return operand
        return Insn(va, size, op, fix(a), fix(b), width if w is None else w, cc, target, imm, rip_at)

    if 0x50 <= byte <= 0x57:
        return finish("push", ("r", (byte & 7) | ((rex & 1) << 3)), w=8)
    if 0x58 <= byte <= 0x5F:
        return finish("pop", ("r", (byte & 7) | ((rex & 1) << 3)), w=8)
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
    if byte == 0x6A:
        value = immediate(1)
        return finish("pushi", ("i", value), w=8)
    if byte == 0x98:
        return finish("cdqe" if wide else "cbw" if opsize else "cwde")
    if byte == 0x99:
        return finish("cqo" if wide else "cwd" if opsize else "cdq")
    if byte == 0xA9:
        value = immediate(2 if width == 2 else 4)
        return finish("test", ("r", RAX), ("i", value), width)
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
    if byte == 0xD3:
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("r", RCX), width)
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
        if kind in (2, 3, 4, 5, 6):
            return finish({2: "not", 3: "neg", 4: "mul", 5: "imul1", 6: "div"}[kind], rm, w=w)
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
    if byte == 0x87:
        reg, rm = modrm()
        return finish("xchg", rm, ("r", reg), width)
    if byte == 0x0F:
        two = window[pos]
        pos += 1
        if two == 0x0B:
            return finish("ud2")
        if 0xC8 <= two <= 0xCF:
            return finish("bswap", ("r", (two & 7) | ((rex & 1) << 3)), w=width)
        if two == 0xC6 and opsize and not repne and not rep:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufpd", ("x", reg), rm, 16, target=value)
        if two == 0x5A:
            reg, rm = modrm(True)
            if rep:
                return finish("cvtss2sd", ("x", reg), rm, 4)
            if repne:
                return finish("cvtsd2ss", ("x", reg), rm, 8)
            if opsize:
                return finish("cvtpd2ps", ("x", reg), rm, 16)
            return finish("cvtps2pd", ("x", reg), rm, 8)
        if two == 0x51:
            reg, rm = modrm(True)
            if repne:
                return finish("sqrtsd", ("x", reg), rm, 8)
            if rep:
                return finish("sqrtss", ("x", reg), rm, 4)
            if opsize:
                return finish("sqrtpd", ("x", reg), rm, 16)
            return finish("sqrtps", ("x", reg), rm, 16)
        if two == 0xC2 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("cmppd", ("x", reg), rm, 16, target=value)
        if two == 0x50 and opsize:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("movmskpd memory operand at %#x" % va)
            return finish("movmskpd", ("r", reg), rm, 4)
        if two == 0x72 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrad" if reg & 7 == 4 else "pslld", rm, ("i", value), 16)
        if two == 0x73 and opsize:
            reg, rm = modrm(True)
            if reg & 7 != 2:
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrlq", rm, ("i", value), 16)
        if two == 0xAB:
            reg, rm = modrm()
            return finish("btsr", rm, ("r", reg), width)
        if two in (0xA3, 0xB3):
            reg, rm = modrm()
            return finish("bt" if two == 0xA3 else "btr", rm, ("r", reg), width)
        if two in (0xBE, 0xBF):
            reg, rm = modrm()
            if two == 0xBE and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                raise EvidenceError("high byte register at %#x" % va)
            return finish("movsx", ("r", reg), rm, width, cc=1 if two == 0xBE else 2)
        if two == 0xBA:
            reg, rm = modrm()
            if reg & 7 not in (4, 6):
                raise EvidenceError("unsupported bit test at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("bt" if reg & 7 == 4 else "btr", rm,
                          ("i", value), width)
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
        if two == 0x13:
            reg, rm = modrm(True)
            if rm[0] == "x":
                raise EvidenceError("movlps register operand at %#x" % va)
            return finish("movq", rm, ("x", reg), 8)
        if two == 0x71 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (2, 4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({2: "psrlw", 4: "psraw", 6: "psllw"}[reg & 7], rm, ("i", value), 16)
        if two in (0x10, 0x11) and repne:
            reg, rm = modrm(True)
            if two == 0x10:
                return finish("movsd", ("x", reg), rm, 8)
            return finish("movsd", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and rep:
            reg, rm = modrm(True)
            if rm[0] == "x":
                raise EvidenceError("movss between registers at %#x" % va)
            if two == 0x10:
                return finish("movss", ("x", reg), rm, 4)
            return finish("movss", rm, ("x", reg), 4)
        if two in (0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F):
            reg, rm = modrm(True)
            if two in (0x10, 0x28, 0x6F):
                return finish("movx", ("x", reg), rm, 16)
            return finish("movx", rm, ("x", reg), 16)
        vector = {(0x57, False): "xorps", (0x57, True): "xorps", (0xEF, True): "xorps", (0x15, True): "unpckhpd", (0x5C, True): "subpd",
                  (0x54, True): "andpd", (0xDF, True): "pandn", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x60, True): "punpcklbw",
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
            return finish("cvttsd2si", ("r", reg), rm, 8 if wide else 4)
        if two == 0x2A and repne:
            reg, rm = modrm()
            return finish("cvtsi2sd", ("x", reg), rm, 8 if wide else 4)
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
        if two == 0xBC and not repne:
            reg, rm = modrm()
            return finish("tzcnt" if rep else "bsf", ("r", reg), rm, width)
        if two == 0xB8 and rep and not repne:
            reg, rm = modrm()
            return finish("popcnt", ("r", reg), rm, width)
        if two in (0xC0, 0xC1):
            reg, rm = modrm()
            return finish("xadd", rm, ("r", reg), 1 if two == 0xC0 else width)
        if two == 0xD6 and opsize:
            reg, rm = modrm(True)
            return finish("movq", rm, ("x", reg), 8)
        if two == 0x16 and not opsize:
            reg, rm = modrm(True)
            return finish("movlhps" if rm[0] == "x" else "movhps", ("x", reg), rm, 8)
        if two == 0x12 and not opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish("movhlps" if rm[0] == "x" else "movlps", ("x", reg), rm, 8)
        if two == 0x7E and rep:
            reg, rm = modrm(True)
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x7E and opsize and not wide:
            reg, rm = modrm()
            return finish("movdout", rm, ("x", reg), 4)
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
        if two == 0xAC:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shrd", rm, ("r", reg), width, target=value)
        if two in (0xB0, 0xB1):
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), 1 if two == 0xB0 else width)
        if two == 0xA5:
            reg, rm = modrm()
            return finish("shld", rm, ("r", reg), width)
        if two == 0xAD:
            reg, rm = modrm()
            return finish("shrd", rm, ("r", reg), width)
        if two == 0xA5:
            reg, rm = modrm()
            return finish("shld", rm, ("r", reg), width)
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



_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with a raw AttributeError -- in some paths only after
    # state had already moved -- instead of the ValueError every
    # other malformed state gets. Preflight before anything moves.
    for name in names:
        if getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


class Memory:
    def __init__(self, image):
        self.image = image
        self.stack = bytearray(STACK_SIZE)
        self.heap = bytearray(HEAP_SIZE)
        self.stack_base = STACK_TOP - STACK_SIZE
        self.fresh = (bytes([STACK_MARK]) * STACK_SIZE, bytes([STACK_MARK]) * HEAP_SIZE)
        self.statics = {}
        self.overlay = None

    def reset(self, used=HEAP_SIZE):
        """Refill the stack and the first `used` heap bytes; the rest must still be untouched."""
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
        self.stack[:] = self.fresh[0]
        self.heap[:used] = memoryview(self.fresh[1])[:used]

    def locate(self, addr, count):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
        if self.stack_base <= addr and addr + count <= STACK_TOP:
            return self.stack, addr - self.stack_base
        if HEAP_BASE <= addr and addr + count <= HEAP_BASE + HEAP_SIZE:
            return self.heap, addr - HEAP_BASE
        if self.overlay is not None and OVERLAY_LOW <= addr and addr + count <= OVERLAY_LOW + 0x60:
            return self.overlay, addr - OVERLAY_LOW
        return None, 0

    def read(self, addr, count):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
        return int.from_bytes(self.bytes_at(addr, count), "little")

    def write(self, addr, count, value):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
        buffer, at = self.locate(addr, count)
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + count] = (value & MASK.get(count, (1 << (8 * count)) - 1)).to_bytes(count, "little")

    def put_bytes(self, addr, data):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
        buffer, at = self.locate(addr, len(data))
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + len(data)] = data

    def bytes_at(self, addr, count):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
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
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics", "overlay")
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
        if kind == "h":
            return self.regs[operand[1]] >> 8 & 0xFF
        if kind == "i":
            return operand[1] & MASK[width]
        return self.memory.read(self.address(operand), width)

    def put(self, operand, width, value):
        value &= MASK[width]
        if operand[0] == "h":
            self.regs[operand[1]] = (self.regs[operand[1]] & ~0xFF00) | value << 8
            return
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

    def push(self, value):
        self.regs[RSP] -= 8
        self.memory.write(self.regs[RSP], 8, value)

    def pop(self):
        value = self.memory.read(self.regs[RSP], 8)
        self.regs[RSP] += 8
        return value

    def stub(self, hook):
        self.keep_rdx = False
        hook(self)
        for reg in VOLATILE:
            self.regs[reg] = POISON
        if not self.keep_rdx:
            self.regs[RDX] = POISON
        self.xmm = [POISON | POISON << 64] * 16

    def run(self, entry, args, stack=()):
        self.regs = [POISON] * 16
        for reg in CALLEE_SAVED:
            self.regs[reg] = 0x1111111111111100 + reg
        for reg, value in args.items():
            self.regs[reg] = value
        self.regs[RSP] = STACK_TOP - 0x100
        for value in reversed(stack):
            self.push(value)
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
            self.push(self.regs[row.a[1]])
        elif op == "pop":
            self.regs[row.a[1]] = self.pop()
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
        elif op == "cmpxchg":
            current = self.get(row.a, width)
            wanted = self.regs[RAX] & MASK[width]
            self.add_sub(wanted, current, 0, width, True)
            if wanted == current:
                self.put(row.a, width, self.get(row.b, width))
            else:
                self.put(("r", RAX), width, current)
        elif op == "xchg":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, second)
            self.put(row.b, width, first)
        elif op == "xadd":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, self.add_sub(first, second, 0, width, False))
            # An aliased register keeps the sum. For memory, use its address before updating the register.
            if row.a != row.b:
                self.put(row.b, width, first)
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
        elif op == "btsr":
            raw = self.get(row.b, width)
            if row.a[0] == "m":
                bits = 8 * width
                offset = raw - (1 << bits) if raw & SIGN[width] else raw
                addr = (self.address(row.a) + (offset >> 3)) & MASK[8]
                bit = offset & 7
                byte = self.memory.read(addr, 1)
                self.cf = bool(byte >> bit & 1)
                self.memory.write(addr, 1, byte | 1 << bit)
            else:
                bit = raw & (8 * width - 1)
                value = self.get(row.a, width)
                self.cf = bool(value >> bit & 1)
                self.put(row.a, width, value | 1 << bit)
        elif op == "btr":
            if row.b[0] == "i":
                # Immediate form (0f ba /6): the index is masked to
                # the operand width and clears that bit within the
                # operand at the base address, unlike the register
                # form's signed bit offset for a memory destination.
                bit = row.b[1] & (8 * width - 1)
                value = self.get(row.a, width)
                self.cf = bool(value >> bit & 1)
                self.put(row.a, width, value & ~(1 << bit))
            elif row.a[0] == "m":
                index = self.get(row.b, width)
                # Memory destination: the index is a signed bit offset
                # from the base address, not masked to the operand
                # width; clear that single bit in its byte.
                signed = index - (1 << (8 * width)) if index & SIGN[width] else index
                addr = (self.address(row.a) + (signed >> 3)) & MASK[8]
                byte = self.memory.read(addr, 1)
                self.cf = bool(byte >> (signed & 7) & 1)
                self.memory.write(addr, 1, byte & ~(1 << (signed & 7)))
            else:
                bit = self.get(row.b, width) & (8 * width - 1)
                value = self.get(row.a, width)
                self.cf = bool(value >> bit & 1)
                self.put(row.a, width, value & ~(1 << bit))
        elif op == "movsx":
            value = self.get(row.b, row.cc)
            self.put(row.a, width, value - (1 << (8 * row.cc)) if value & SIGN[row.cc] else value)
        elif op == "ror":
            bits = 8 * width
            masked = self.get(row.b, 1) & (63 if width == 8 else 31)
            count = masked % bits
            value = self.get(row.a, width)
            result = (value >> count | value << (bits - count)) & MASK[width]
            self.put(row.a, width, result)
            if masked:  # CF is the last bit rotated; OF is defined for a count of 1
                self.cf = bool(result & SIGN[width])
                if masked == 1:
                    self.of = self.cf != bool(result >> (bits - 2) & 1)
        elif op == "rol":
            bits = 8 * width
            masked = self.get(row.b, 1) & (63 if width == 8 else 31)
            count = masked % bits
            value = self.get(row.a, width)
            result = (value << count | value >> (bits - count)) & MASK[width]
            self.put(row.a, width, result)
            if masked:  # CF is the last bit rotated; OF is defined for a count of 1
                self.cf = bool(result & 1)
                if masked == 1:
                    self.of = bool(result & SIGN[width]) != self.cf
        elif op == "bt":
            # BT copies the selected bit to CF without modifying the
            # destination; the index is an immediate (0f ba /4) or a
            # register (0f a3).
            if row.b[0] != "i" and row.a[0] == "m":
                # Memory destination with a register index: the index
                # is a signed bit offset from the base address, not
                # masked to the operand width (the immediate form
                # stays masked, as does a register destination).
                index = self.get(row.b, width)
                signed = index - (1 << (8 * width)) if index & SIGN[width] else index
                addr = (self.address(row.a) + (signed >> 3)) & MASK[8]
                self.cf = bool(self.memory.read(addr, 1) >> (signed & 7) & 1)
            else:
                bit = row.b[1] if row.b[0] == "i" else self.get(row.b, width)
                self.cf = bool(self.get(row.a, width) >> (bit & (8 * width - 1)) & 1)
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
        elif op == "imul3":
            bits = 8 * width
            left, right = self.get(row.b, width), row.target & MASK[width]
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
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
                self.set_logic(result, width)
                # CF is the last bit shifted out; OF is defined for a count of 1.
                if op == "shl":
                    self.cf = bool(value << count >> 8 * width & 1)
                else:
                    source = value - (1 << (8 * width)) if op == "sar" and value & SIGN[width] else value
                    self.cf = bool(source >> (count - 1) & 1)
                if count == 1:
                    self.of = bool((value ^ result) & SIGN[width])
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
            self.regs[RAX] = ((self.regs[RAX] & 0xFFFF) ^ 0x8000) - 0x8000 & MASK[4]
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
        elif op == "bswap":
            self.put(row.a, width, int.from_bytes(self.get(row.a, width).to_bytes(width, "little"), "big"))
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
            else:
                # A zero count still writes a dword, which clears bits 63..32.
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
                    result = left / right if right else float("nan") if left == 0 or left != left else float("-inf") if (left_bits ^ src) & 0x80000000 else float("inf")
                if result != result:
                    result_bits = 0xFFC00000
                else:
                    try:
                        result_bits = struct.unpack("<I", struct.pack("<f", result))[0]
                    except OverflowError:
                        result_bits = 0xFF800000 if result < 0 else 0x7F800000
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | result_bits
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
        elif op == "bsf":
            source = self.get(row.b, row.width)
            self.zf = source == 0
            if source:
                self.put(row.a, row.width, (source & -source).bit_length() - 1)
        elif op == "popcnt":
            source = self.get(row.b, row.width)
            self.cf = self.of = self.sf = self.pf = self.af = False
            self.zf = source == 0
            self.put(row.a, row.width, bin(source).count("1"))
        elif op == "movhps":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | self.get(row.b, 8) << 64
        elif op == "movlhps":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | (self.xmm[row.b[1]] & MASK[8]) << 64
        elif op == "movlps":
            self.xmm[row.a[1]] = self.xmm[row.a[1]] >> 64 << 64 | self.get(row.b, 8)
        elif op == "movhlps":
            self.xmm[row.a[1]] = self.xmm[row.a[1]] >> 64 << 64 | self.xmm[row.b[1]] >> 64
        elif op == "movdout":
            self.put(row.a, 4, self.xmm[row.b[1]] & MASK[4])
        elif op == "punpcklqdq":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | (self.vector(row.b) & MASK[8]) << 64
        elif op in ("pslld", "psrad"):
            value, lanes = self.xmm[row.a[1]], 0
            for shift in (0, 32, 64, 96):
                lane = (value >> shift) & MASK[4]
                if op == "pslld":
                    lane = (lane << row.b[1]) & MASK[4]
                else:
                    lane = ((lane - (1 << 32) if lane & SIGN[4] else lane) >> row.b[1]) & MASK[4]
                lanes |= lane << shift
            self.xmm[row.a[1]] = lanes
        elif op == "pandn":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] ^ ((1 << 128) - 1)) & self.vector(row.b)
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
        else:
            raise Halt("unmodelled operation %s at %#x" % (op, row.va))

    def vector(self, operand):
        if operand[0] == "x":
            return self.xmm[operand[1]]
        return int.from_bytes(self.memory.bytes_at(self.address(operand), 16), "little")



class Real:
    """Every code address runs for real, but for the skipped stub targets."""

    def __init__(self, low, high):
        self.low, self.high, self.skip = low, high, set()

    def __contains__(self, va):
        return self.low <= va < self.high and va not in self.skip


OVERLAY_LOW = 0x64EFC80
MARK_BASE = 0x7700000000

# ---------------------------------------------------------------------------------------------
# Node #115 validator snapshot lookup: fixture, rule list, cases, byte edits.
# ---------------------------------------------------------------------------------------------

VALIDATOR = 0x36C8430
DEQUE_SEARCH = 0x4551810
ITER_NEXT = 0x37C5530
STATUS_DROP = 0x36DAE30
PANIC_SLOTS = (0x64DF620, 0x64DF4C0, 0x64DF830)
FREE_SLOT = 0x64DF4A0
DROP_TABLES = ((0x79B9C0, 0x3D, 0x9B), (0x79BC30, 0xF0, 0x19))
DROP_LADDER = {0x160: 0x36DAFCC, 0x16F: 0x36DAF09, 0x17D: 0x36DAF09, 0x188: 0x36DAEF5}
DROP_EXIT = 0x36DAFEA
STATUS_AT = HEAP_BASE + 0x3500
OWNED_AT = HEAP_BASE + 0x100000
NICHE = 1 << 63
S_AT = HEAP_BASE + 0x3000
SIGNER_AT = HEAP_BASE + 0x3200
EPOCH_AT = HEAP_BASE + 0x3300
ITER_AT = HEAP_BASE + 0x3400
ARENA_AT = HEAP_BASE + 0x30000
ARENA_END_AT = HEAP_BASE + 0x3F0000
HEAP_USED = 0x3F0000
STATUS_NO_SNAPSHOT = 0x9B
STATUS_NOT_MEMBER = 0x2B
INNER = dict(ksz=32, vsz=0x48, koff=0, voff=0x168, parent=0x160, pidx=0x480, length=0x482, edges=0x488, leaf=0x488, internal=0x4E8)
OUTER = dict(ksz=8, vsz=0x30, koff=0x218, voff=0, parent=0x210, pidx=0x270, length=0x272, edges=0x278, leaf=0x278, internal=0x2D8)
VEC_ELEMENT = 0x68
VEC_ADDRESS_AT = 0x40
TREE_ADDRESS_AT = 0x20
RING_ELEMENT = 0x38
FILL = 0xA5


def capacity(height):
    return 11 if height == 0 else 12 * capacity(height - 1) + 11


def minimum(height):
    return 1 if height == 0 else 1 + 2 * minimum(height - 1)


def tree_height(count):
    height = 0
    while count > capacity(height):
        height += 1
    return height


def address(seed):
    return bytes([0x30 + (seed * 7 & 0x3F)]) + bytes(15) +bytes([seed >> 8 & 255, seed & 255, (seed * 5 + 1) & 255, seed % 251 + 1])


class Watch:
    """Every code address runs for real; entering the status drop is reported to a callback."""

    def __init__(self, low, high, enter):
        self.low, self.high, self.enter = low, high, enter

    def __contains__(self, va):
        if va == STATUS_DROP:
            self.enter()
        return self.low <= va < self.high


class Lookup:
    """Machine plus the fixture of one lookup; the status drop is a recording stub, everything else runs as bytes."""

    def __init__(self, image, patches=None, cache=None):
        self.image = image
        machine = self.machine = Machine(image, patches)
        text = image.named[".text"]
        machine.real = Watch(text["address"], text["address"] + text["size"], self.on_drop)
        machine.step_limit = 600000
        machine.memory.statics = dict(image.relative())
        fake = MARK_BASE + FREE_SLOT
        machine.memory.statics[FREE_SLOT] = fake
        machine.slots[fake] = self.on_free
        for slot in PANIC_SLOTS:
            fake = MARK_BASE + slot
            machine.memory.statics[slot] = fake
            machine.slots[fake] = self.on_panic
        if cache:
            machine.cache = dict(cache)
            for va in (patches or {}):
                for back in range(16):
                    machine.cache.pop(va - back, None)
        self.log, self.top, self.stream, self.info = [], ARENA_AT, Stream(5), None

    def on_panic(self, machine):
        raise Panicked("panic path reached")

    def on_free(self, machine):
        self.log.append(("free", machine.regs[RDI], machine.regs[RSI], machine.regs[RDX]))

    def on_drop(self):
        machine = self.machine
        word = self.read(machine.regs[RDI], 2)
        if word == STATUS_NO_SNAPSHOT:
            self.log.append(("drop", word, self.read(machine.regs[RDI] + 8)))
        else:
            self.log.append(("drop", word))

    def read(self, at, size=8):
        return self.machine.memory.read(at, size)

    def write(self, at, value, size=8):
        self.machine.memory.write(at, size, value)

    def data(self, at, size):
        return self.machine.memory.bytes_at(at, size)

    def put(self, at, data):
        self.machine.memory.put_bytes(at, data)

    def alloc(self, size):
        at = self.top
        self.top += (size + 15) & ~15
        if self.top > ARENA_END_AT:
            raise Halt("fixture arena full")
        self.put(at, bytes([FILL]) * ((size + 15) & ~15))
        return at

    # ---- fixtures ---------------------------------------------------------------------------
    def build_tree(self, entries, geom, height=None):
        """B-tree of (key bytes, value bytes) pairs in the node layout `geom`; returns (root, height)."""
        count = len(entries)
        if count == 0:
            return 0, 0
        height = tree_height(count) if height is None else height

        def node(items, level):
            at = self.alloc(geom["leaf"] if level == 0 else geom["internal"])
            self.put(at + geom["koff"], bytes(geom["ksz"] * 11))
            if level == 0:
                chosen = items
                kids = []
            else:
                smallest = max(2, -(-(len(items) + 1) // (capacity(level - 1) + 1)))
                largest = min(12, (len(items) + 1) // (minimum(level - 1) + 1))
                fan = smallest + self.stream.next(largest - smallest + 1)
                room = len(items) - (fan - 1)
                sizes = [room // fan + (1 if index < room % fan else 0) for index in range(fan)]
                chosen, kids, cursor = [], [], 0
                for index, size in enumerate(sizes):
                    kids.append(node(items[cursor:cursor + size], level - 1))
                    cursor += size
                    if index < fan - 1:
                        chosen.append(items[cursor])
                        cursor += 1
            for index, (key, value) in enumerate(chosen):
                self.put(at + geom["koff"] + geom["ksz"] * index, key)
                self.put(at + geom["voff"] + geom["vsz"] * index, value)
            self.write(at + geom["length"], len(chosen), 2)
            for index, kid in enumerate(kids):
                self.write(at + geom["edges"] + 8 * index, kid)
                self.write(kid + geom["parent"], at)
                self.write(kid + geom["pidx"], index, 2)
            return at
        return node(entries, height), height

    def build_ring(self, elements, size, head, spare):
        """Ring buffer of equal sized elements starting at physical slot `head`; returns (cap, buf, head, len)."""
        count = len(elements)
        cap = count + spare
        buf = self.alloc(max(1, cap) * size)
        for index, element in enumerate(elements):
            self.put(buf + ((head + index) % cap) * size, element)
        return cap, buf, (head % cap if cap else 0), count

    def vec_value(self, snap):
        addrs = snap["addrs"]
        elements = [bytes([0x11 + n % 7]) * VEC_ADDRESS_AT + a + bytes([0x22]) * (VEC_ELEMENT - VEC_ADDRESS_AT - 20) for n, a in enumerate(addrs)]
        cap, buf, head, length = self.build_ring(elements, VEC_ELEMENT, snap["head"], snap["spare"])
        if cap == 0:
            cap = snap["spare"] or 0
        return struct.pack("<QQQQQQ", cap, buf, head, length, FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def tree_value(self, snap):
        addrs = snap["addrs"]
        entries = []
        for n, a in enumerate(addrs):
            key = (n + 1).to_bytes(4, "big") + bytes([0x44]) * 28
            value = bytes([0x55 + n % 3]) * TREE_ADDRESS_AT + a + bytes([0x66]) * (0x48 - TREE_ADDRESS_AT - 20)
            entries.append((key, value))
        root, height = self.build_tree(entries, INNER)
        return struct.pack("<QQQQQQ", NICHE, root, height, len(addrs), FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def snapshot_value(self, snap):
        return self.vec_value(snap) if snap["kind"] == "vec" else self.tree_value(snap)

    def prepare(self, world):
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.log, self.top, self.stream = [], ARENA_AT, Stream(world["shape"])
        self.put(S_AT, bytes([FILL]) * 0x100)
        snaps = world["snaps"]
        values = [(struct.pack("<Q", snap["epoch"]), self.snapshot_value(snap)) for snap in snaps]
        if world["outer"] == "tree":
            root, height = self.build_tree([(k, v) for k, v in values], OUTER)
            self.write(S_AT, NICHE)
            self.write(S_AT + 8, root)
            self.write(S_AT + 0x10, height)
            self.write(S_AT + 0x18, len(snaps))
        else:
            elements = [k + v for k, v in values]
            cap, buf, head, length = self.build_ring(elements, RING_ELEMENT, world["head"], world["spare"])
            for offset, value in zip((0, 8, 0x10, 0x18), (cap, buf, head, length)):
                self.write(S_AT + offset, value)
        self.write(S_AT + 0x58, world["epoch"])
        self.put(SIGNER_AT, world["signer"])
        self.put(EPOCH_AT, struct.pack("<Q", world["epoch"]))
        return self.data(S_AT, 0x100)

    def run(self, world):
        before = self.prepare(world)
        got = self.machine.run(VALIDATOR, {RDI: S_AT, RSI: SIGNER_AT}) & 0xFF
        if self.data(S_AT, 0x100) != before:
            raise Halt("the lookup wrote into its argument")
        return got, tuple(self.log)

    def run_search(self, world):
        """The ring binary search called directly; returns (rax, rdx)."""
        self.prepare(dict(world, outer="ring"))
        got = self.machine.run(DEQUE_SEARCH, {RDI: S_AT, RSI: EPOCH_AT})
        return ("search", got, self.machine.regs[RDX])

    def run_status(self, word, mode):
        """The status drop called directly on a record of this word; returns whether the arm of the jump tables was entered."""
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.log = []
        self.put(OWNED_AT, struct.pack("<Q", OWNED_AT + 0x800) * 0x100)
        owned = struct.pack("<Q", OWNED_AT + 0x800)
        if mode == "zero":
            payload = bytes(0x30)
        elif mode == "owned":
            payload = owned * 6
        else:
            tag = int(mode[1:])
            payload = struct.pack("<QQ", tag, tag * 3 + 1) + owned * 4
        self.put(STATUS_AT, struct.pack("<Q", word) + payload)
        machine.seen = set()
        machine.step_limit = 30000
        try:
            machine.run(STATUS_DROP, {RDI: STATUS_AT})
            outcome = "returned"
        except Panicked:
            outcome = "panic"
        except Halt as error:
            outcome = "halt"
            if str(error).startswith("fixture") or "unmodelled" in str(error):
                raise
        self.info = (outcome, tuple(self.log))
        return ("status", drop_arm(self.image, word) in machine.seen)

    def check_tree(self, root, height, geom, keys):
        """Walk a fixture B-tree through its own fields: lengths, parent and parent-index words must agree; returns the in-order keys."""
        out = []

        def walk(node, level, parent, index):
            if parent is not None and (self.read(node + geom["parent"]) != parent or self.read(node + geom["pidx"], 2) != index):
                raise EvidenceError("parent link of node %#x" % node)
            length = self.read(node + geom["length"], 2)
            if length > 11 or (level and length == 0):
                raise EvidenceError("node length %d" % length)
            for slot in range(length + 1 if level else length):
                if level:
                    walk(self.read(node + geom["edges"] + 8 * slot), level - 1, node, slot)
                if slot < length:
                    out.append(self.data(node + geom["koff"] + geom["ksz"] * slot, geom["ksz"]))
        if root:
            walk(root, height, None, 0)
        if out != list(keys):
            raise EvidenceError("tree keys are not the sorted input")
        return out

    def run_iter(self, world):
        """The B-tree iterator called len+1 times; returns the key and value bytes it yields."""
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.top, self.log, self.stream = ARENA_AT, [], Stream(world["shape"])
        entries = world["entries"]
        root, height = self.build_tree(entries, INNER, world.get("height"))
        self.check_tree(root, height, INNER, [key for key, _ in entries])
        tag = 1 if root else 0
        state = struct.pack("<QQQQQQQQQ", tag, 0, root, height, tag, 0, root, height, len(entries))
        self.put(ITER_AT, state)
        out = []
        for _ in range(len(entries) + 1 + world.get("extra", 0)):
            got = machine.run(ITER_NEXT, {RDI: ITER_AT})
            if got == 0:
                out.append(None)
                continue
            out.append((self.data(got, 32), self.data(machine.regs[RDX], 0x48)))
        return ("iter", tuple(out), self.read(ITER_AT + 0x40))



# ---------------------------------------------------------------------------------------------
# Node #115 snapshot member queries: by address (0x36ca5b0), by key (0x36ca940), key search (0x4559a60).
# ---------------------------------------------------------------------------------------------

BY_ADDRESS = 0x36CA5B0
BY_KEY = 0x36CA940
KEY_SEARCH = 0x4559A60
MEMCMP_SLOT = 0x64DFB50
OUT_AT = HEAP_BASE + 0x3600
KEY_AT = HEAP_BASE + 0x3280
STATUS_HIT = 0x1A2
STATUS_KEY_MISS = 0x98
OUT_SIZE = 0x40


class Stream:
    """xorshift64: the same numbers on every Python version."""

    def __init__(self, seed):
        self.state = (seed * 0x9E3779B97F4A7C15 + 0x1234567) & MASK[8] or 1

    def next(self, bound):
        x = self.state
        x ^= x << 13 & MASK[8]
        x ^= x >> 7
        x ^= x << 17 & MASK[8]
        self.state = x
        return x % bound


def entry_key(serial, rank):
    """32 byte key; the rank sits in bytes 12..15 so byte order is rank order."""
    return bytes([0x20 + serial % 5]) * 12 + rank.to_bytes(4, "big") + bytes([0x31 + serial % 7]) * 16


def memcmp_stub(machine):
    left = machine.memory.bytes_at(machine.regs[RDI], machine.regs[RDX])
    right = machine.memory.bytes_at(machine.regs[RSI], machine.regs[RDX])
    result = 0
    for a, b in zip(left, right):
        if a != b:
            result = a - b
            break
    machine.regs[RAX] = result & MASK[8]


class Members(Lookup):
    """Lookup fixture with keyed snapshot values and a memcmp stub in its GOT slot."""

    def __init__(self, image, patches=None, cache=None):
        super().__init__(image, patches, cache)
        fake = MARK_BASE + MEMCMP_SLOT
        self.machine.memory.statics[MEMCMP_SLOT] = fake
        self.machine.slots[fake] = memcmp_stub

    def vec_value(self, snap):
        elements = [key + bytes([0x11 + n % 7]) * (VEC_ADDRESS_AT - 32) + a + bytes([0x22]) * (VEC_ELEMENT - VEC_ADDRESS_AT - 20)
                    for n, (key, a) in enumerate(snap["entries"])]
        cap, buf, head, length = self.build_ring(elements, VEC_ELEMENT, snap["head"], snap["spare"])
        if cap == 0:
            cap = snap["spare"] or 0
        return struct.pack("<QQQQQQ", cap, buf, head, length, FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def tree_value(self, snap):
        entries = [(key, bytes([0x55 + n % 3]) * TREE_ADDRESS_AT + a + bytes([0x66]) * (0x48 - TREE_ADDRESS_AT - 20))
                   for n, (key, a) in enumerate(snap["entries"])]
        root, height = self.build_tree(entries, INNER)
        return struct.pack("<QQQQQQ", NICHE, root, height, len(entries), FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def start(self, world):
        before = self.prepare(world)
        self.put(KEY_AT, world["key"])
        self.put(OUT_AT, bytes([FILL]) * OUT_SIZE)
        return before

    def finish(self, before, got, args):
        if self.data(S_AT, 0x100) != before:
            raise Halt("the query wrote into its store")
        if self.machine.regs[RAX] != OUT_AT:
            raise Halt("the query did not return its output pointer")
        return got

    def read_out(self):
        word = self.read(OUT_AT, 2)
        out = bytearray(bytes([FILL]) * OUT_SIZE)
        out[0:2] = struct.pack("<H", word)
        if word == STATUS_NO_SNAPSHOT:
            payload = self.read(OUT_AT + 8)
            out[8:16] = bytes(8)
        elif word == STATUS_HIT:
            width = 32 if self.width == 32 else 20
            payload = self.data(OUT_AT + 2, width)
            out[2:2 + width] = payload
        else:
            payload = None
        if self.data(OUT_AT, OUT_SIZE) != bytes(out):
            raise Halt("the query wrote outside the fields of its status")
        return word, payload

    def run_by_address(self, world):
        before = self.start(world)
        self.width = 32
        self.machine.run(BY_ADDRESS, {RDI: OUT_AT, RSI: S_AT, RDX: SIGNER_AT, RCX: world["epoch"]})
        return self.finish(before, ("query",) + self.read_out() + (tuple(self.log),), None)

    def run_by_key(self, world):
        before = self.start(world)
        self.width = 20
        self.machine.run(BY_KEY, {RDI: OUT_AT, RSI: S_AT, RDX: KEY_AT, RCX: world["epoch"]})
        return self.finish(before, ("query",) + self.read_out() + (tuple(self.log),), None)

    def run_key_search(self, world):
        """The key search called directly on one ring of 0x68 byte elements; returns (al, rdx)."""
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.log, self.top, self.stream = [], ARENA_AT, Stream(world["shape"])
        elements = [key + bytes([0x11]) * 32 + bytes([0x22]) * 0x28 for key in world["keys"]]
        cap, buf, head, length = self.build_ring(elements, VEC_ELEMENT, world["head"], world["spare"])
        if cap == 0:
            cap = world["spare"]
        for offset, value in zip((0, 8, 0x10, 0x18), (cap, buf, head, length)):
            self.write(S_AT + offset, value)
        self.put(KEY_AT, world["key"])
        got = machine.run(KEY_SEARCH, {RDI: S_AT, RSI: KEY_AT})
        return ("key_search", got & 0xFF, machine.regs[RDX])


# ---------------------------------------------------------------------------------------------
# The separately written rule list.
# ---------------------------------------------------------------------------------------------

def snapshot_of(world):
    return next((s for s in world["snaps"] if s["epoch"] == world["epoch"]), None)


def spec_by_address(world):
    """No snapshot of this epoch: 0x9b with a zero word. Else the key of the LAST entry (in key order) whose address equals the signer."""
    snap = snapshot_of(world)
    if snap is None:
        return ("query", STATUS_NO_SNAPSHOT, 0, ())
    hits = [key for key, addr in snap["entries"] if addr == world["signer"]]
    if not hits:
        return ("query", STATUS_NOT_MEMBER, None, ())
    return ("query", STATUS_HIT, hits[-1], ())


def spec_by_key(world):
    """No snapshot of this epoch: 0x9b. Else the address stored under the exact key, with one drop of a 0x98 record; a missing key is 0x98 alone."""
    snap = snapshot_of(world)
    if snap is None:
        return ("query", STATUS_NO_SNAPSHOT, 0, ())
    for key, addr in snap["entries"]:
        if key == world["key"]:
            return ("query", STATUS_HIT, addr, (("drop", STATUS_KEY_MISS),))
    return ("query", STATUS_KEY_MISS, None, ())


def spec_key_search(world):
    keys = list(world["keys"])
    if world["key"] in keys:
        return ("key_search", 0, keys.index(world["key"]))
    return ("key_search", 1, sum(1 for k in keys if k < world["key"]))


# ---------------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------------

def make_member_snaps(stream, count, kinds, serial, sizes):
    snaps, epoch = [], (1 << 40 if serial % 3 == 0 else 100) + stream.next(50)
    for index in range(count):
        epoch += 1 + stream.next(9)
        kind = kinds[stream.next(len(kinds))]
        size = sizes[stream.next(len(sizes))]
        base = serial * 1000 + index * 300
        addrs = [address(base + n) for n in range(size)]
        if size >= 3 and stream.next(4) == 0:
            addrs[2] = addrs[0]
        entries = tuple((entry_key(serial, 2 * (n + 1)), addrs[n]) for n in range(size))
        snaps.append(dict(epoch=epoch, kind=kind, head=stream.next(7), spare=stream.next(4), entries=entries))
    return snaps


def member_world(shape, outer, snap_count, kinds, sizes, target, probe):
    stream = Stream(shape)
    snaps = make_member_snaps(stream, snap_count, kinds, shape, sizes)
    if snaps:
        epoch = snaps[{"first": 0, "middle": len(snaps) // 2, "last": len(snaps) - 1}.get(target, 0)]["epoch"]
    else:
        epoch = 150
    if target == "below":
        epoch = snaps[0]["epoch"] - 1 if snaps else 99
    elif target == "above":
        epoch = snaps[-1]["epoch"] + 1 if snaps else 9999
    elif target == "between" and len(snaps) > 1:
        epoch = snaps[0]["epoch"] + 1 if snaps[1]["epoch"] - snaps[0]["epoch"] > 1 else snaps[0]["epoch"]
    elif target == "alias":
        epoch = (snaps[0]["epoch"] + (1 << 32)) if snaps else (1 << 32)
    snap = next((s for s in snaps if s["epoch"] == epoch), None)
    members = list(snap["entries"]) if snap else []
    others = [e for s in snaps if s is not snap for e in s["entries"]]
    key = entry_key(shape, 4 * 1000 + 1)
    signer = address(60000 + shape)
    if probe in ("first", "middle", "last") and members:
        key, signer = members[{"first": 0, "middle": len(members) // 2, "last": -1}[probe]]
    elif probe == "dup" and members:
        key, signer = members[0]
    elif probe == "other" and others:
        key, signer = others[stream.next(len(others))]
    elif probe in ("gap_low", "gap_mid", "gap_high") and members:
        rank = {"gap_low": 1, "gap_mid": 2 * (len(members) // 2) + 1, "gap_high": 2 * len(members) + 1}[probe]
        key = entry_key(shape, rank)
        signer = members[stream.next(len(members))][1]
    elif probe.startswith("near") and members:
        pick = members[stream.next(len(members))]
        key = bytearray(pick[0])
        signer = bytearray(pick[1])
        key[{"near_first": 0, "near_mid": 14, "near_16": 16, "near_last": 31}[probe]] ^= 1
        signer[{"near_first": 0, "near_mid": 15, "near_16": 16, "near_last": 19}[probe]] ^= 1
        key, signer = bytes(key), bytes(signer)
    return dict(shape=shape, outer=outer, snaps=snaps, epoch=epoch, signer=signer, key=key, head=stream.next(5), spare=stream.next(4),
                target=target, probe=probe, kinds="".join(kind[0] for kind in kinds))


def swapped_world(world):
    """The same logical world in the other store forms: ring <-> tree outside, vec <-> tree inside."""
    snaps = [dict(snap, kind="tree" if snap["kind"] == "vec" else "vec") for snap in world["snaps"]]
    return dict(world, outer="tree" if world["outer"] == "ring" else "ring", snaps=snaps,
                kinds="".join("t" if kind == "v" else "v" for kind in world["kinds"]))


TARGETS = ("first", "middle", "last", "below", "between", "above", "alias")
PROBES = ("first", "middle", "last", "dup", "other", "absent", "gap_low", "gap_mid", "gap_high", "near_first", "near_mid", "near_16", "near_last")
SNAP_COUNTS = (0, 1, 2, 3, 6, 11, 12, 25)
SIZES_SMALL = (0, 1, 2, 3, 5, 10, 11, 12, 13, 20, 40, 143, 144)
SIZES_LARGE = (0, 1, 11, 12, 20)
KIND_SETS = (("vec",), ("tree",), ("vec", "tree"))


def key_search_world(serial, count, spare, head, pick):
    keys = tuple(entry_key(serial, 2 * (n + 1)) for n in range(count))
    if pick < 2 * count + 1:
        key = entry_key(serial, pick)
    else:
        probe = bytearray(keys[pick % count])
        probe[(pick * 5) % 32] ^= 1 << (pick % 8)
        key = bytes(probe)
    return dict(shape=serial, keys=keys, key=key, head=head, spare=spare)


def all_cases():
    serial = 0
    for entry in (BY_ADDRESS, BY_KEY):
        for outer in ("ring", "tree"):
            for snap_count in SNAP_COUNTS:
                for kinds in KIND_SETS:
                    for target in TARGETS:
                        for probe in PROBES:
                            serial += 1
                            sizes = SIZES_SMALL if snap_count <= 6 else SIZES_LARGE
                            yield ("by_address" if entry == BY_ADDRESS else "by_key", entry,
                                   member_world(serial, outer, snap_count, kinds, sizes, target, probe))
    for serial in range(1, 1 + 3000):
        stream = Stream(serial + 30000)
        count = SNAP_COUNTS[stream.next(len(SNAP_COUNTS))]
        base = member_world(serial + 30000, ("ring", "tree")[stream.next(2)], count, ("vec", "tree"), SIZES_LARGE + (2, 3, 10),
                            TARGETS[stream.next(len(TARGETS))], PROBES[stream.next(len(PROBES))])
        entry = (BY_ADDRESS, BY_KEY)[stream.next(2)]
        label = "form_pair_address" if entry == BY_ADDRESS else "form_pair_key"
        yield (label, entry, base)
        yield (label, entry, swapped_world(base))
    exhaustive = 0
    for count in range(1, 8):
        for spare in range(0, 3):
            for head in range(0, count + spare):
                for pick in range(0, 2 * count + 1 + count):
                    exhaustive += 1
                    yield ("key_search_exhaustive", KEY_SEARCH, key_search_world(50000 + exhaustive, count, spare, head, pick))
    for serial in range(1, 1 + 1500):
        stream = Stream(serial + 9000)
        count = (8, 12, 13, 24, 40, 100)[stream.next(6)]
        spare = stream.next(4)
        head = stream.next(count + spare)
        yield ("key_search", KEY_SEARCH, key_search_world(70000 + serial, count, spare, head, stream.next(3 * count + 1)))
    for level in range(1, 4):
        for hit in range(2):
            serial += 1
            size = (12, 144, 300)[level - 1]
            base = member_world(80000 + level * 2 + hit, "tree", 2, ("tree",), (size,), "last", "last" if hit else "absent")
            yield ("tree_height", BY_KEY, base)
            yield ("tree_height", BY_ADDRESS, base)


# ---------------------------------------------------------------------------------------------
# Runner, byte edits and controls
# ---------------------------------------------------------------------------------------------

SCOPE = {
    BY_ADDRESS: ("snapshot_key_by_address", "real"), BY_KEY: ("snapshot_address_by_key", "real"),
    KEY_SEARCH: ("ring_key_search", "real"), DEQUE_SEARCH: ("ring_epoch_search", "real"),
    ITER_NEXT: ("btree_iter_next", "real"), STATUS_DROP: ("status_drop", "real"),
}
STATE = {}
MUTANT_CASES = 64
WORKERS = 4
SAMPLE_EVERY = 61


def run_case(lookup, entry, world):
    if entry == KEY_SEARCH:
        return lookup.run_key_search(world), spec_key_search(world)
    try:
        if entry == BY_ADDRESS:
            return lookup.run_by_address(world), spec_by_address(world)
        return lookup.run_by_key(world), spec_by_key(world)
    except Panicked:
        return ("panic",), (entry,)


def case_label(entry, got):
    if entry == KEY_SEARCH:
        return "found" if got[1] == 0 else "absent"
    if got[0] == "panic":
        return "panic"
    return "status %#x" % got[1]


def edits_for(image, rows):
    edits = []
    for row in rows:
        data = bytes(image.blob[image.offset(row.va):image.offset(row.va) + row.size])
        if row.op == "jcc":
            at = row.size - 5 if row.size >= 6 else 0
            edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
        elif row.op in ("cmov", "set"):
            at = next(i for i in range(row.size) if data[i] == 0x0F) + 1
            edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
        elif row.imm_at is not None and row.op not in ("call", "jmp"):
            edits.append((row.va, "immediate", {row.va + row.imm_at: data[row.imm_at] ^ 1}))
    return edits


def round_robin(by_kind):
    queues = [list(by_kind[kind]) for kind in sorted(by_kind, key=lambda kind: hashlib.sha256(str(kind).encode()).hexdigest())]
    picked = []
    while queues and len(picked) < MUTANT_CASES:
        for queue in list(queues):
            picked.append(queue.pop(0))
            if not queue:
                queues.remove(queue)
            if len(picked) == MUTANT_CASES:
                break
    return picked


CAUGHT = (Halt, EvidenceError, Panicked, KeyError, IndexError, ValueError, OverflowError, struct.error, TypeError)


def mutant_task(job):
    va, kind, patch = job
    state = STATE
    picked = state["reach"].get(va, [])
    lookup = Members(state["image"], patch, state["cache"])
    lookup.machine.step_limit = 80000
    for index in picked:
        case_kind, entry, world = state["cases"][index]
        try:
            got, want = run_case(lookup, entry, world)
        except CAUGHT:
            return va, kind, "killed", "%s:%d" % (case_kind, index)
        if got != want:
            return va, kind, "killed", "%s:%d" % (case_kind, index)
    return va, kind, "survived", "equal on %d picked cases" % len(picked)


def flawed(world, entry, flaw):
    """The rule list with one deliberate mistake; it must disagree with the bytes somewhere."""
    good = spec_by_address(world) if entry == BY_ADDRESS else spec_by_key(world)
    snaps = world["snaps"]
    epoch, signer, key = world["epoch"], world["signer"], world["key"]
    snap = snapshot_of(world)
    if flaw == "nearest_lower_epoch":
        lower = [s for s in snaps if s["epoch"] <= epoch]
        return spec_for(dict(world, epoch=lower[-1]["epoch"]), entry) if lower else good
    if flaw == "epoch_low_32_bits":
        near = next((s for s in snaps if s["epoch"] & MASK[4] == epoch & MASK[4]), None)
        return spec_for(dict(world, epoch=near["epoch"]), entry) if near else good
    if flaw == "swapped_missing_codes":
        swap = {STATUS_NO_SNAPSHOT: STATUS_NOT_MEMBER if entry == BY_ADDRESS else STATUS_KEY_MISS,
                (STATUS_NOT_MEMBER if entry == BY_ADDRESS else STATUS_KEY_MISS): STATUS_NO_SNAPSHOT}
        return ("query", swap.get(good[1], good[1])) + good[2:] if good[1] != STATUS_HIT else good
    if flaw == "first_snapshot_only" and snaps and snaps[0]["epoch"] != epoch:
        return ("query", STATUS_NO_SNAPSHOT, 0, ())
    if entry == BY_ADDRESS:
        if snap is None:
            return good
        hits = [k for k, a in snap["entries"] if a == signer]
        if flaw == "first_match" and hits:
            return ("query", STATUS_HIT, hits[0], ())
        if flaw == "address_prefix_16" and any(a[:16] == signer[:16] for _, a in snap["entries"]) and not hits:
            return ("query", STATUS_HIT, next(k for k, a in snap["entries"] if a[:16] == signer[:16]), ())
        if flaw == "address_suffix_16" and any(a[4:] == signer[4:] for _, a in snap["entries"]) and not hits:
            return ("query", STATUS_HIT, next(k for k, a in snap["entries"] if a[4:] == signer[4:]), ())
        if flaw == "any_snapshot":
            every = [k for s in snaps for k, a in s["entries"] if a == signer]
            return ("query", STATUS_HIT, every[-1], ()) if every and not hits else good
        if flaw == "skip_last_entry":
            hits = [k for k, a in snap["entries"][:-1] if a == signer]
            return ("query", STATUS_HIT, hits[-1], ()) if hits else ("query", STATUS_NOT_MEMBER, None, ())
        if flaw == "address_returned" and hits:
            return ("query", STATUS_HIT, signer, ())
        if flaw == "empty_snapshot_member" and not snap["entries"]:
            return ("query", STATUS_HIT, bytes(32), ())
        return good
    if snap is None:
        return good
    exact = [a for k, a in snap["entries"] if k == key]
    if flaw == "key_prefix_16":
        loose = [a for k, a in snap["entries"] if k[:16] == key[:16]]
        return ("query", STATUS_HIT, loose[0], (("drop", STATUS_KEY_MISS),)) if loose and not exact else good
    if flaw == "key_suffix_16":
        loose = [a for k, a in snap["entries"] if k[16:] == key[16:]]
        return ("query", STATUS_HIT, loose[0], (("drop", STATUS_KEY_MISS),)) if loose and not exact else good
    if flaw == "nearest_lower_key":
        lower = [a for k, a in snap["entries"] if k <= key]
        return ("query", STATUS_HIT, lower[-1], (("drop", STATUS_KEY_MISS),)) if lower and not exact else good
    if flaw == "no_drop_on_hit" and exact:
        return ("query", STATUS_HIT, exact[0], ())
    if flaw == "drop_on_miss" and not exact:
        return ("query", STATUS_KEY_MISS, None, (("drop", STATUS_KEY_MISS),))
    if flaw == "key_returned" and exact:
        return ("query", STATUS_HIT, key, (("drop", STATUS_KEY_MISS),))
    if flaw == "any_snapshot":
        every = [a for s in snaps for k, a in s["entries"] if k == key]
        return ("query", STATUS_HIT, every[0], (("drop", STATUS_KEY_MISS),)) if every and not exact else good
    return good


def spec_for(world, entry):
    return spec_by_address(world) if entry == BY_ADDRESS else spec_by_key(world)


FLAWS = (
    ("nearest_lower_epoch", (BY_ADDRESS, BY_KEY)), ("epoch_low_32_bits", (BY_ADDRESS, BY_KEY)), ("swapped_missing_codes", (BY_ADDRESS, BY_KEY)),
    ("first_snapshot_only", (BY_ADDRESS, BY_KEY)), ("any_snapshot", (BY_ADDRESS, BY_KEY)),
    ("first_match", (BY_ADDRESS,)), ("address_prefix_16", (BY_ADDRESS,)), ("address_suffix_16", (BY_ADDRESS,)),
    ("skip_last_entry", (BY_ADDRESS,)), ("address_returned", (BY_ADDRESS,)), ("empty_snapshot_member", (BY_ADDRESS,)),
    ("key_prefix_16", (BY_KEY,)), ("key_suffix_16", (BY_KEY,)), ("nearest_lower_key", (BY_KEY,)),
    ("no_drop_on_hit", (BY_KEY,)), ("drop_on_miss", (BY_KEY,)), ("key_returned", (BY_KEY,)),
)


def flawed_search(world, flaw):
    keys, key = list(world["keys"]), world["key"]
    if flaw == "insertion_after_equal":
        return ("key_search", 1, sum(1 for k in keys if k <= key)) if key in keys else spec_key_search(world)
    if flaw == "prefix_16_equal":
        near = [i for i, k in enumerate(keys) if k[:16] == key[:16]]
        return ("key_search", 0, near[0]) if near and key not in keys else spec_key_search(world)
    return spec_key_search(world)


SEARCH_FLAWS = ("insertion_after_equal", "prefix_16_equal")


def damaged_geometry():
    rows = []
    for name in ("inner", "outer"):
        for field in ("length", "edges", "voff", "koff", "parent", "pidx"):
            if name == "outer" and field == "pidx":
                continue
            rows.append((name, field))
    rows += [("element", "address"), ("element", "key")]
    return rows


def geometry_task(job):
    name, key = job
    state = STATE
    saved = dict(INNER if name == "inner" else OUTER)
    global VEC_ADDRESS_AT, VEC_ELEMENT
    saved_vec = (VEC_ADDRESS_AT, VEC_ELEMENT)
    try:
        if name == "element":
            if key == "address":
                VEC_ADDRESS_AT += 8
            else:
                VEC_ELEMENT += 8
        else:
            geom = INNER if name == "inner" else OUTER
            geom[key] = geom[key] + 8
        lookup = Members(state["image"])
        lookup.machine.step_limit = 80000
        for index in state["geometry_cases"]:
            case_kind, entry, world = state["cases"][index]
            try:
                got, want = run_case(lookup, entry, world)
            except CAUGHT:
                return name, key, True
            if got != want:
                return name, key, True
        return name, key, False
    finally:
        (INNER if name == "inner" else OUTER).update(saved)
        VEC_ADDRESS_AT, VEC_ELEMENT = saved_vec


def range_controls(image):
    """Inputs outside the claimed domain; each must be refused or contradicted."""
    rows = []

    def attempt(name, action):
        try:
            action()
        except (EvidenceError, Halt, Panicked, IndexError, KeyError, ValueError, struct.error):
            rows.append((name, True))
        else:
            rows.append((name, False))
    attempt("digest of the wrong file", lambda: load_image(BINARY, "0" * 64))
    attempt("by-address entry inside a function, not an FDE start", lambda: image.exact_fde(BY_ADDRESS + 1))
    attempt("by-key entry inside a function, not an FDE start", lambda: image.exact_fde(BY_KEY + 1))
    attempt("address outside every FDE", lambda: image.fde(0x100))
    attempt("address outside every file-backed section", lambda: image.offset(0x10))
    lookup = Members(image)

    def fixture_overflow():
        global ARENA_END_AT
        world = member_world(3, "ring", 3, ("tree",), (143,), "first", "absent")
        old = ARENA_END_AT
        ARENA_END_AT = ARENA_AT + 0x100
        try:
            lookup.run_by_key(world)
        finally:
            ARENA_END_AT = old
    attempt("fixture arena too small", fixture_overflow)

    def stuck_step_limit():
        small = Members(image)
        small.machine.step_limit = 20
        small.run_by_address(member_world(5, "ring", 6, ("vec",), (3,), "last", "first"))
    attempt("step limit of 20 instructions", stuck_step_limit)

    def other_signer():
        world = member_world(9, "ring", 6, ("vec",), (3,), "last", "first")
        got, want = run_case(lookup, BY_ADDRESS, world)
        if got != spec_by_address(dict(world, signer=address(1))):
            raise EvidenceError("different signer gives a different result")
    attempt("rule list asked about a different signer", other_signer)

    def other_key():
        world = member_world(9, "tree", 6, ("tree",), (5,), "last", "first")
        got, want = run_case(lookup, BY_KEY, world)
        if got != spec_by_key(dict(world, key=entry_key(9, 4001))):
            raise EvidenceError("different key gives a different result")
    attempt("rule list asked about a different key", other_key)

    def unsorted_ring():
        # a ring whose keys are not in order is outside the claimed domain: the search must contradict the rank rule
        world = key_search_world(1, 6, 0, 0, 5)
        world["keys"] = tuple(reversed(world["keys"]))
        got = lookup.run_key_search(world)
        if got != spec_key_search(world):
            raise EvidenceError("unsorted ring contradicts the rank rule")
    attempt("ring keys in descending order", unsorted_ring)
    return rows


def function_rows(image, reached):
    table = {}
    for target in sorted(SCOPE):
        low, high = image.exact_fde(target)
        rows = [row for row in decode_range(image, low, high) if row.va in reached]
        for row in rows:
            row.data = bytes(image.blob[image.offset(row.va):image.offset(row.va) + row.size])
        table[target] = rows
    return table


def analyse(image, workers=WORKERS):
    cases = list(all_cases())
    STATE.update(image=image, cases=cases)
    result = dict(case_count=len(cases))
    scenarios, reached, groups = [], set(), collections.Counter()
    lookup = Members(image)
    seen_count, kept = collections.Counter(), collections.defaultdict(lambda: collections.defaultdict(list))
    geometry_cases = []
    for index, (kind, entry, world) in enumerate(cases):
        lookup.machine.seen = set()
        got, want = run_case(lookup, entry, world)
        if got != want:
            raise EvidenceError("case %d (%s): %r against %r" % (index, kind, got, want))
        label = case_label(entry, got)
        groups[(kind, label)] += 1
        if entry == KEY_SEARCH:
            shape = (kind, label, len(world["keys"]) > 7)
        else:
            shape = (kind, label, world["outer"], world["kinds"], world["target"])
        for va in lookup.machine.seen:
            seen_count[(va, shape)] += 1
            if seen_count[(va, shape)] <= 3:
                kept[va][shape].append(index)
        reached |= lookup.machine.seen
        if entry != KEY_SEARCH and index % 13 == 0 and len(geometry_cases) < 400:
            geometry_cases.append(index)
        if entry == KEY_SEARCH and index % 97 == 0 and len(geometry_cases) < 450:
            geometry_cases.append(index)
        if index % SAMPLE_EVERY == 0:
            if entry == KEY_SEARCH:
                scenarios.append((index, kind, "ring", len(world["keys"]), "-", label, 0, lookup.machine.steps))
            else:
                scenarios.append((index, kind, world["outer"], len(world["snaps"]), "%#x" % world["epoch"], label, len(got[3]), lookup.machine.steps))
    result["scenarios"], result["groups"] = scenarios, groups
    STATE["reach"] = {va: round_robin(by_kind) for va, by_kind in kept.items()}
    STATE["cache"] = lookup.machine.cache
    STATE["geometry_cases"] = geometry_cases
    result["reached"] = reached
    result["table_rows"] = function_rows(image, reached)
    edit_jobs = []
    for target, rows in sorted(result["table_rows"].items()):
        edit_jobs += edits_for(image, rows)
    geometry_jobs = damaged_geometry()
    with multiprocessing.get_context("fork").Pool(workers) as pool:
        mutants = pool.map(mutant_task, edit_jobs, 4)
        geometry = pool.map(geometry_task, geometry_jobs)
    flaw_rows = []
    for flaw, entries in FLAWS:
        for entry in entries:
            detected, where = False, ""
            for index, (kind, ent, world) in enumerate(cases):
                if ent != entry:
                    continue
                if flawed(world, entry, flaw) != spec_for(world, entry):
                    detected, where = True, "%s:%d" % (kind, index)
                    break
            flaw_rows.append(("%s/%s" % (SCOPE[entry][0], flaw), detected, where))
    for flaw in SEARCH_FLAWS:
        detected, where = False, ""
        for index, (kind, ent, world) in enumerate(cases):
            if ent == KEY_SEARCH and flawed_search(world, flaw) != spec_key_search(world):
                detected, where = True, "%s:%d" % (kind, index)
                break
        flaw_rows.append(("ring_key_search/%s" % flaw, detected, where))
    result["mutants"], result["geometry"], result["flaws"] = mutants, geometry, flaw_rows
    result["ranges"] = range_controls(image)
    result["edit_count"] = len(edit_jobs)
    return result


def render(result, image):
    files = {}

    def tsv(name, header, rows):
        files[name] = "\n".join(["\t".join(header)] + ["\t".join(str(cell) for cell in row) for row in rows]) + "\n"

    sizes = {target: image.exact_fde(target)[1] - target for target in SCOPE}
    reached_rows = result["table_rows"]
    tsv("path.tsv", ("name", "address", "role", "body_bytes", "reached_rows", "reached_bytes"),
        [(SCOPE[target][0], "%#x" % target, SCOPE[target][1], sizes[target], len(reached_rows.get(target, ())), sum(row.size for row in reached_rows.get(target, ()))) for target in sorted(SCOPE)])
    tsv("function-rows.tsv", ("function", "address", "size", "bytes", "operation"),
        [(SCOPE[target][0], "%#x" % row.va, row.size, bytes(row.data).hex(), row.op) for target in sorted(reached_rows) for row in reached_rows[target]])
    constants = []
    for target in sorted(reached_rows):
        for row in reached_rows[target]:
            if row.op in ("call", "jmp", "jcc", "push", "pop", "ret"):
                continue
            for operand in (row.a, row.b):
                if operand is not None and operand[0] == "i":
                    constants.append((SCOPE[target][0], "%#x" % row.va, bytes(row.data).hex(), row.op, "%#x" % operand[1]))
    tsv("constants.tsv", ("function", "address", "bytes", "operation", "immediate"), constants)
    tsv("layouts.tsv", ("structure", "field", "offset", "meaning"), LAYOUT_ROWS)
    tsv("scenarios.tsv", ("case", "group", "outer", "count", "epoch", "result", "drops", "steps"), result["scenarios"])
    tsv("mutations.tsv", ("address", "kind", "outcome", "detail"), [("%#x" % va, kind, outcome, detail) for va, kind, outcome, detail in result["mutants"]])
    controls = []
    for name, field, detected in result["geometry"]:
        controls.append(("layout_field_moved", "%s %s +8" % (name, field), detected, ""))
    for flaw, detected, where in result["flaws"]:
        controls.append(("rule_list_flaw", flaw, detected, where))
    for va, kind, outcome, detail in result["mutants"]:
        if outcome == "killed":
            controls.append(("byte_edit", "%#x %s" % (va, kind), True, detail))
    for name, detected in result["ranges"]:
        controls.append(("out_of_range", name, detected, ""))
    tsv("controls.tsv", ("control", "what", "detected", "first_witness"), controls)
    survivors = [item for item in result["mutants"] if item[2] == "survived"]
    detected = sum(1 for item in controls if item[2])
    summary = {
        "binary": "artifacts/node/115/hl-node", "sha256": SHA256,
        "functions_real": len(SCOPE), "cases": result["case_count"],
        "case_groups": {"%s/%s" % key[:2]: count for key, count in sorted(result["groups"].items())},
        "instructions_reached": sum(len(rows) for rows in reached_rows.values()),
        "byte_edits_possible": result["edit_count"], "byte_edits_killed": sum(1 for item in result["mutants"] if item[2] == "killed"), "byte_edits_survived": len(survivors),
        "controls": len(controls), "controls_detected": detected,
    }
    files["evidence.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    files["measure.json"] = json.dumps({"cases": result["case_count"], "negative_controls": len(controls), "negative_detected": detected,
                                        "byte_edits_survived": len(survivors)}, indent=1, sort_keys=True) + "\n"
    return files


LAYOUT_ROWS = (
    ("store argument", "cap or niche", "+0x00", "0x8000000000000000 selects the B-tree form, any other value is the ring capacity"),
    ("store argument", "buf or root", "+0x08", "ring buffer pointer, or B-tree root"),
    ("store argument", "head or height", "+0x10", "ring head slot, or B-tree height"),
    ("store argument", "length", "+0x18", "number of snapshots"),
    ("ring element", "size", "0x38", "u64 epoch then a 0x30 byte snapshot value"),
    ("snapshot value", "cap or niche", "+0x00", "niche selects a key B-tree, else a ring of 0x68 byte elements"),
    ("snapshot value", "buf or root / head or height / length", "+0x08 / +0x10 / +0x18", ""),
    ("vec element", "key", "+0x00", "32 bytes, ascending, compared with memcmp (GOT slot 0x64dfb50)"),
    ("vec element", "address", "+0x40", "20 bytes"),
    ("tree node", "key / value", "+0x00 stride 0x20 / +0x168 stride 0x48", "address at value +0x20"),
    ("output record", "status word", "+0x00", "0x1a2 hit, 0x2b address not a member, 0x98 key absent, 0x9b no snapshot of the epoch"),
    ("output record", "payload", "+0x02", "32 byte key (by address) or 20 byte address (by key); 0x9b stores a zero qword at +0x08"),
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    image = load_image()
    files = render(analyse(image), image)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (args.out / name).write_text(text, encoding="ascii", newline="\n")
    print(json.dumps({"files": sorted(files)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
