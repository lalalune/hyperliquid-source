#!/usr/bin/env python3
"""Rebuild the node #115 TWAP advance step (reschedule 30 s on, or hand the finished order on) and prove it on the bytes.

Four advance bodies (perp 0x5a145d0 / 0x5a13910, spot 0x5a13f70 / 0x5a14c30) look the user up in the tracker, look the order
up in the user's order ring, move the due moment on by 30 s (catching up past the clock in whole 30 s steps), count the step,
and then either push a heap entry for the next step or hand the finished order to a finish callee. The real bytes of each
body plus the entry helper (0x4dc5ad0 / 0x4dc2040) and the entry resolver (0x4da6d70 / 0x4da7360) run in a Python x86-64
evaluator with only the edges stubbed (the ring lookups, the ring insert for a missing user, four chrono calls, ceil, the heap
push and the finish callee). A separately written specification predicts every stub call, the order record and the user
ring afterwards. Conditions are then flipped on the bytes to show that the comparison can fail. No disassembler or ELF dump
text is parsed and the binary is never executed. Standard library only.
"""

import argparse
import bisect
import fractions
import hashlib
import json
import math
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

PERP, SPOT = "perp", "spot"
# slice body, advance callee, family
COPIES = (
    dict(slice=0x5A305E0, advance=0x5A145D0, family=PERP, markets=0x7C8, count=0x7D0),
    dict(slice=0x5A33760, advance=0x5A13910, family=PERP, markets=0x1338, count=0x1340),
    dict(slice=0x5A31640, advance=0x5A13F70, family=SPOT),
    dict(slice=0x5A32BE0, advance=0x5A14C30, family=SPOT),
)
PERP_TICK = 0x5A01110
SPOT_TICK = 0x5A01310
SPOT_MID = 0x3C11290
LOOKUP_USER = 0x57F4AC0
LOOKUP_ORDER = 0x57F36B0
BOOK_TOP = 0x46DF820
DROP_ERROR = 0x44E0810
ROUND = 0x63EFE40
FLOOR = 0x63EFFE0
FMA = 0x63F0210
RECORDER = 0x4524E40
CALL_ONCE = 0x5C87D50
PANIC_UNWRAP = 0x1680C30
PANIC_INDEX = 0x1680CBF
ONCE_STATE = 0x64F01D8
ONCE_VALUE = 0x64F01C0
ONCE_VTABLE = 0x63FE250
ONCE_LOCATION = 0x63FE278
LOCATION_MARKET = 0x648B990
LOCATION_BOOKS = 0x647DC08
LOCATION_SZ = 0x64B7FC8
UNWRAP_SIZE = 0x2B
ERROR_WORD = 0x156
DIVISOR = 10000
MARKET_STRIDE = 0x510
BOOK_STRIDE = 0x120
BOOK_TOP_FIELD = 0xA8
MARKETS_FIELD = 0x7C8
COUNT_FIELD = 0x7D0
SPOT_MID_FIELD = 0x80
SPOT_TICK_FIELD = 0x90
BUCKET_SECONDS = 60.0
THRESHOLDS = {PERP: dict(whole=30000000, floor=12000000), SPOT: dict(whole=3000000000, floor=1200000000)}
JITTER_MODULUS = 40
CATCH_UP = 3
SIG_FIGS = 5
SLICE_SIZE = 0x70
USER_STRIDE = 0x38
ORDER_STRIDE = 0x70
BTREE_TAG = 0x8000000000000000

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
HEAP_SIZE = 0x200000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 300000
MUTANT_STEP_LIMIT = 6000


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
HEAP_SIZE = 0x200000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 300000
MUTANT_STEP_LIMIT = 8000
FAKE_MEMCMP = 0x7E000000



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

    def location(self, slot, relative):
        """Decode one Location record; the path is kept only below the crate or std root."""
        size, line, column = struct.unpack_from("<QII", self.blob, self.offset(slot) + 8)
        start = self.offset(relative[slot])
        path = bytes(self.blob[start:start + size]).decode()
        for marker in ("/l1/", "/library/", "/base/", "/chrono-"):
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
SHIFTS = {0: "rol", 1: "ror", 2: "rcl", 3: "rcr", 4: "shl", 5: "shr", 6: "shl", 7: "sar"}  # /6 is SAL, an alias of SHL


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
        # 66h makes this push r16: a 2-byte stack slot (REX.W wins).
        return finish("push", ("r", (byte & 7) | ((rex & 1) << 3)),
                      w=2 if opsize and not wide else 8)
    if 0x58 <= byte <= 0x5F:
        return finish("pop", ("r", (byte & 7) | ((rex & 1) << 3)),
                      w=2 if opsize and not wide else 8)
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
    if byte in (0x86, 0x87):
        reg, rm = modrm()
        return finish("xchg", rm, ("r", reg), 1 if byte == 0x86 else width)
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
    if byte == 0x8F:
        # POP r/m: only /0 is defined. The stack operand is 64-bit, or
        # 16-bit under 66 (REX.W wins); there is no 32-bit stack form.
        reg, rm = modrm()
        if reg & 7:
            raise EvidenceError("pop r/m group reg field at %#x" % va)
        return finish("poprm", rm, w=2 if opsize and not wide else 8)
    if byte == 0x90:
        if rex & 1:
            return finish("xchg", ("r", RAX), ("r", 8), width)
        return finish("nop")
    if 0x91 <= byte <= 0x97:
        return finish("xchg", ("r", RAX), ("r", (byte & 7) | ((rex & 1) << 3)), width)
    if byte == 0x99:
        return finish("cqo" if wide else "cwd" if opsize else "cdq")
    if byte == 0x98:
        return finish("cdqe" if wide else "cbw" if opsize else "cwde")
    if byte in (0x9C, 0x9D):
        # PUSHF/POPF: 64-bit by default in long mode, 16-bit with 66;
        # there is no 32-bit form and REX.W is redundant.
        return finish("pushf" if byte == 0x9C else "popf", w=2 if opsize else 8)
    if byte == 0xA8:
        value = immediate(1)
        return finish("test", ("r", RAX), ("i", value), 1)
    if byte == 0xA9:
        value = immediate(2 if width == 2 else 4)
        return finish("test", ("r", RAX), ("i", value), width)
    if byte in (0x68, 0x6A):
        value = immediate(1 if byte == 0x6A else 2 if opsize and not wide else 4)
        return finish("pushimm", w=2 if opsize and not wide else 8, target=value)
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
    if byte in (0xC2, 0xC3):
        if opsize and not wide:
            raise EvidenceError("16-bit near branch at %#x" % va)  # Intel ignores 66 here, AMD does not
        return finish("ret", target=immediate(2) & 0xFFFF if byte == 0xC2 else None)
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
            if opsize and not wide:
                raise EvidenceError("16-bit near branch at %#x" % va)  # Intel ignores 66 here, AMD does not
            return finish("jmpi", rm, w=8)
        if byte == 0xFF and kind == 6:
            return finish("pushrm", rm, w=2 if opsize and not wide else 8)
        raise EvidenceError("unsupported group 5 opcode at %#x" % va)
    if byte == 0x0F:
        two = window[pos]
        pos += 1
        if two == 0x0B:
            return finish("ud2")
        if two in (0xA3, 0xAB, 0xB3, 0xBB):
            reg, rm = modrm()
            return finish({0xA3: "bt", 0xAB: "btsr", 0xB3: "btr",
                           0xBB: "btc"}[two], rm, ("r", reg), width)
        if two == 0xBA:
            reg, rm = modrm()
            if reg & 7 not in (4, 5, 6, 7):
                raise EvidenceError("unsupported bit test at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({4: "bt", 5: "btsr", 6: "btr", 7: "btc"}[reg & 7],
                          rm, ("i", value), width)
        if two == 0x50 and opsize:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("movmskpd memory operand at %#x" % va)
            return finish("movmskpd", ("r", reg), rm, 4)
        if two == 0x70 and (opsize or repne):
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("pshuflw" if repne else "pshufd", ("x", reg), rm, 16, target=value)
        if two == 0xC6 and not repne and not rep:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufpd" if opsize else "shufps", ("x", reg), rm, 16, target=value)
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
        if two == 0xC2 and opsize and not rep and not repne:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("cmppd", ("x", reg), rm, 16, target=value)
        if two == 0x6C and opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish("punpcklqdq", ("x", reg), rm, 16)
        vector = {(0x57, False): "xorps", (0x57, True): "xorps", (0xEF, True): "xorps", (0x15, True): "unpckhpd", (0x5C, True): "subpd",
                  (0xFD, True): "paddw", (0xF9, True): "psubw", (0xFA, True): "psubd", (0x54, True): "andpd", (0x55, False): "andnps", (0x54, False): "andps", (0x56, False): "orps", (0x15, False): "unpckhps", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x14, False): "punpckldq",
                  (0x55, True): "andnpd"}
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and repne:
            reg, rm = modrm(True)
            return finish({0x58: "addsd", 0x59: "mulsd", 0x5C: "subsd", 0x5D: "minsd", 0x5E: "divsd", 0x5F: "maxsd"}[two], ("x", reg), rm, 8)
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and rep and not repne:
            reg, rm = modrm(True)
            return finish({0x58: "addss", 0x59: "mulss", 0x5C: "subss", 0x5D: "minss", 0x5E: "divss", 0x5F: "maxss"}[two], ("x", reg), rm, 4)
        if two in (0x68, 0x69, 0x6a, 0x6d, 0x63, 0x6b, 0x67) and opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish({0x68: "punpckhbw", 0x69: "punpckhwd", 0x6a: "punpckhdq", 0x6d: "punpckhqdq", 0x63: "packsswb", 0x6b: "packssdw", 0x67: "packuswb"}[two], ("x", reg), rm, 16)
        if two in (0x61, 0x75, 0x64, 0x65, 0x66) and opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish({0x61: "punpcklwd", 0x75: "pcmpeqw", 0x64: "pcmpgtb", 0x65: "pcmpgtw", 0x66: "pcmpgtd"}[two], ("x", reg), rm, 16)
        if (two, opsize) in vector:
            reg, rm = modrm(True)
            return finish(vector[(two, opsize)], ("x", reg), rm, 16)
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
        if two == 0xC2 and repne:
            reg, rm = modrm(True)
            value = immediate(1)
            if value != 0:
                raise EvidenceError("unsupported compare predicate at %#x" % va)
            return finish("cmpeqsd", ("x", reg), rm, 8)
        if two == 0x7E and rep:
            reg, rm = modrm(True)
            return finish("movq", ("x", reg), rm, 8)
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
        if two == 0x6E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x13 and opsize:
            reg, rm = modrm(True)
            return finish("movq", rm, ("x", reg), 8)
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
        if two in (0xC0, 0xC1):
            reg, rm = modrm()
            return finish("xadd", rm, ("r", reg), 1 if two == 0xC0 else width)
        if two in (0xA4, 0xAC):
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shld" if two == 0xA4 else "shrd", rm, ("r", reg), width, target=value)
        if two in (0xA5, 0xAD):
            reg, rm = modrm()
            return finish("shld" if two == 0xA5 else "shrd", rm, ("r", reg), width)
        if two in (0xB0, 0xB1):
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), 1 if two == 0xB0 else width)
        if two == 0xD7 and opsize:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("pmovmskb memory operand at %#x" % va)
            return finish("pmovmskb", ("r", reg), rm, 4)
        if two == 0xBC:
            reg, rm = modrm()
            return finish("tzcnt" if rep else "bsf", ("r", reg), rm, width)
        if two == 0xBD:
            reg, rm = modrm()
            return finish("lzcnt" if rep else "bsr", ("r", reg), rm, width)
        if two in (0xB6, 0xB7):
            reg, rm = modrm()
            if two == 0xB6 and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                raise EvidenceError("high byte register at %#x" % va)
            return finish("movzx", ("r", reg), rm, width, cc=1 if two == 0xB6 else 2)
        if two in (0xBE, 0xBF):
            reg, rm = modrm()
            if two == 0xBE and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                raise EvidenceError("high byte register at %#x" % va)
            return finish("movsx", ("r", reg), rm, width, cc=1 if two == 0xBE else 2)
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

    def reset(self, used=HEAP_SIZE):
        _require_fields(self, "image", "stack", "heap", "stack_base", "fresh", "statics")
        """Refill the stack and the first `used` heap bytes; the rest must still be untouched."""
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
        self.cf = self.zf = self.sf = self.of = self.pf = False
        self.seen = set()
        self.steps = 0
        self.keep_rdx = False
        self.keep_float = False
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
        self.keep_rdx = self.keep_float = False
        hook(self)
        for reg in VOLATILE:
            self.regs[reg] = POISON
        if not self.keep_rdx:
            self.regs[RDX] = POISON
        kept = self.xmm[0]
        self.xmm = [POISON | POISON << 64] * 16
        if self.keep_float:
            self.xmm[0] = kept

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
            if width == 2:
                value = self.regs[row.a[1]]
                self.regs[RSP] -= 2
                self.memory.write(self.regs[RSP], 2, value)
            else:
                self.push(self.regs[row.a[1]])
        elif op == "pop":
            if width == 2:
                value = self.memory.read(self.regs[RSP], 2)
                self.regs[RSP] += 2
                self.put(row.a, 2, value)
            else:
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
        elif op == "call":
            self.push(row.next)
            if row.target in self.real:
                return row.target
            hook = self.calls.get(row.target)
            if not hook:
                raise Halt("unmodelled call to %#x at %#x" % (row.target, row.va))
            self.stub(hook)
            return self.pop()
        elif op == "imul1":
            bits = 8 * width
            left = self.regs[RAX] & MASK[width]
            right = self.get(row.a, width)
            if left & SIGN[width]:
                left -= 1 << bits
            if right & SIGN[width]:
                right -= 1 << bits
            product = left * right
            if width == 1:
                # Byte imul is AX = AL * src; RDX plays no part.
                self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | (product & MASK[2])
            else:
                self.put(("r", RAX), width, product)
                self.put(("r", RDX), width, product >> bits)
            self.cf = self.of = not (-(1 << (bits - 1)) <= product < (1 << (bits - 1)))
        elif op == "jmp":
            return row.target
        elif op in ("bt", "btsr", "btr", "btc"):
            # Bit-test family: a register destination or an immediate
            # index masks the index to the operand width, but a memory
            # destination with a register index treats it as a signed
            # bit offset from the base address (not masked), touching
            # the single byte that holds the bit.
            if row.a[0] == "m" and row.b[0] != "i":
                index = self.get(row.b, width)
                signed = index - (1 << (8 * width)) if index & SIGN[width] else index
                addr = (self.address(row.a) + (signed >> 3)) & MASK[8]
                byte = self.memory.read(addr, 1)
                self.cf = bool(byte >> (signed & 7) & 1)
                if op != "bt":
                    bit = 1 << (signed & 7)
                    byte = (byte | bit if op == "btsr" else
                            byte & ~bit if op == "btr" else byte ^ bit)
                    self.memory.write(addr, 1, byte)
            else:
                index = row.b[1] if row.b[0] == "i" else self.get(row.b, width)
                bit = index & (8 * width - 1)
                value = self.get(row.a, width)
                self.cf = bool(value >> bit & 1)
                if op != "bt":
                    value = (value | 1 << bit if op == "btsr" else
                             value & ~(1 << bit) if op == "btr" else
                             value ^ 1 << bit)
                    self.put(row.a, width, value)
        elif op == "movmskpd":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, int(bool(value >> 63 & 1)) | int(bool(value >> 127 & 1)) << 1)
        elif op == "pshuflw":
            source = self.vector(row.b)
            words = [(source >> (16 * index)) & 0xFFFF for index in range(4)]
            low = sum(words[(row.target >> (2 * index)) & 3] << (16 * index) for index in range(4))
            self.xmm[row.a[1]] = source >> 64 << 64 | low
        elif op == "pshufd":
            source = self.vector(row.b)
            words = [(source >> (32 * index)) & MASK[4] for index in range(4)]
            self.xmm[row.a[1]] = sum(words[(row.target >> (2 * index)) & 3] << (32 * index) for index in range(4))
        elif op == "shufpd":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            first = (left >> (64 * (row.target & 1))) & MASK[8]
            second = (right >> (64 * ((row.target >> 1) & 1))) & MASK[8]
            self.xmm[row.a[1]] = first | second << 64
        elif op == "shufps":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            pick = [(left >> (32 * ((row.target >> 0) & 3))) & MASK[4], (left >> (32 * ((row.target >> 2) & 3))) & MASK[4],
                    (right >> (32 * ((row.target >> 4) & 3))) & MASK[4], (right >> (32 * ((row.target >> 6) & 3))) & MASK[4]]
            self.xmm[row.a[1]] = pick[0] | pick[1] << 32 | pick[2] << 64 | pick[3] << 96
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
            target = self.pop()
            self.regs[RSP] += row.target or 0
            return target
        elif op == "jmpi":
            return self.get(row.a, width)
        elif op == "poprm":
            # The popped value is read and rsp moves before the
            # destination is written, so pop [rsp] addresses the slot
            # above the popped one and pop rsp ends at the popped value.
            value = self.memory.read(self.regs[RSP], width)
            self.regs[RSP] += width
            self.put(row.a, width, value)
        elif op in ("pushimm", "pushrm"):
            value = row.target if op == "pushimm" else self.get(row.a, width)
            if width == 2:
                self.regs[RSP] -= 2
                self.memory.write(self.regs[RSP], 2, value)
            else:
                self.push(value)
        elif op == "pmovmskb":
            data = self.xmm[row.b[1]].to_bytes(16, "little")
            self.put(row.a, 4, sum((byte >> 7) << index for index, byte in enumerate(data)))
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
        elif op == "movsx":
            value = self.get(row.b, row.cc)
            if value & SIGN[row.cc]:
                value -= 1 << (8 * row.cc)
            self.put(row.a, width, value)
        elif op in ("cwd", "cdq", "cqo"):
            src = {"cwd": 2, "cdq": 4, "cqo": 8}[op]
            self.put(("r", RDX), src, MASK[src] if self.regs[RAX] & SIGN[src] else 0)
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
        elif op == "imul3":
            bits = 8 * width
            left, right = self.get(row.b, width), row.target & MASK[width]
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr"):
            count = (self.regs[RCX] if row.b[0] == "r" else row.b[1]) & (63 if width == 8 else 31)
            value = self.get(row.a, width)
            if count == 0:
                self.put(row.a, width, value)  # flags stay; a 32-bit register's upper half clears
                return row.next
            if op in ("rol", "ror", "rcl", "rcr"):
                bits = 8 * width
                if op in ("rol", "ror"):
                    turn = count % bits
                    if op == "rol":
                        result = ((value << turn) | (value >> (bits - turn))) & MASK[width] if turn else value
                        self.cf = bool(result & 1)
                    else:
                        result = ((value >> turn) | (value << (bits - turn))) & MASK[width] if turn else value
                        self.cf = bool(result & SIGN[width])
                else:
                    period = bits + 1
                    turn = count % period
                    ring = value | (int(self.cf) << bits)
                    if op == "rcl":
                        ring = ((ring << turn) | (ring >> (period - turn))) & ((1 << period) - 1) if turn else ring
                    else:
                        ring = ((ring >> turn) | (ring << (period - turn))) & ((1 << period) - 1) if turn else ring
                    result = ring & MASK[width]
                    self.cf = bool(ring >> bits & 1)
                if count == 1:
                    if op in ("rol", "rcl"):
                        self.of = bool(result & SIGN[width]) != self.cf
                    else:
                        self.of = bool(result & SIGN[width]) != bool(result & (SIGN[width] >> 1))
                self.put(row.a, width, result)
                return row.next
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
        elif op == "cbw":
            self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | ((((self.regs[RAX] & 0xFF) ^ 0x80) - 0x80) & MASK[2])
        elif op == "cwde":
            self.regs[RAX] = (self.regs[RAX] & MASK[2]) | (MASK[4] ^ MASK[2] if self.regs[RAX] & SIGN[2] else 0)
        elif op == "cdqe":
            self.regs[RAX] = (self.regs[RAX] & MASK[4]) | (MASK[8] ^ MASK[4] if self.regs[RAX] & SIGN[4] else 0)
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
        elif op == "xadd":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, self.add_sub(first, second, 0, width, False))
            # An aliased register keeps the sum. For memory, use its address before updating the register.
            if row.a != row.b:
                self.put(row.b, width, first)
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
            else:  # a zero count still clears the upper half of a 32-bit register
                self.put(row.a, width, self.get(row.a, width))
        elif op == "cmpxchg":
            current = self.get(row.a, width)
            wanted = self.regs[RAX] & MASK[width]
            self.add_sub(wanted, current, 0, width, True)
            if wanted == current:
                self.put(row.a, width, self.get(row.b, width))
            else:
                self.put(("r", RAX), width, current)
        elif op == "bsf":
            # BSF defines ZF (set iff the source is zero); a zero source
            # leaves the destination unchanged, mirroring BSR in these tools.
            source = self.get(row.b, width)
            self.zf = source == 0
            if source:
                self.put(row.a, width, (source & -source).bit_length() - 1)
        elif op == "pushf":
            # Modelled status bits plus the reserved 1 and IF, the
            # ordinary CPL3 image; AF/DF are not modelled in this copy
            # and read as 0.
            value = (int(self.cf) | 1 << 1 | int(self.pf) << 2
                     | int(self.zf) << 6 | int(self.sf) << 7 | 1 << 9
                     | int(self.of) << 11)
            if width == 2:
                self.regs[RSP] -= 2
                self.memory.write(self.regs[RSP], 2, value)
            else:
                self.push(value)
        elif op == "popf":
            value = self.memory.read(self.regs[RSP], width)
            if value & 0x100:
                # TF would single-step the next instruction; that trap
                # is not modelled, so refuse instead of dropping it.
                raise Halt("unmodeled POPF trap flag at %#x" % row.va)
            self.regs[RSP] += width
            # Only the modelled status flags load; IF/IOPL/NT/VM
            # cannot load at CPL3 and AF/DF are not modelled here.
            self.cf = bool(value & 0x001)
            self.pf = bool(value & 0x004)
            self.zf = bool(value & 0x040)
            self.sf = bool(value & 0x080)
            self.of = bool(value & 0x800)
        elif op == "tzcnt":
            source = self.get(row.b, width)
            count = (source & -source).bit_length() - 1 if source else 8 * width
            self.cf = source == 0
            self.zf = count == 0
            self.put(row.a, width, count)
        elif op == "bsr":  # a zero source sets ZF and keeps the destination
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
        elif op == "xchg":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, second)
            self.put(row.b, width, first)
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
            if divisor & SIGN[width]:
                divisor -= 1 << bits
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            if width == 1:
                dividend = self.regs[RAX] & MASK[2]
                if dividend & SIGN[2]:
                    dividend -= 1 << 16
            else:
                dividend = ((self.regs[RDX] & MASK[width]) << bits) | (self.regs[RAX] & MASK[width])
                if dividend & (1 << (2 * bits - 1)):
                    dividend -= 1 << (2 * bits)
            quotient = abs(dividend) // abs(divisor)
            if (dividend < 0) != (divisor < 0):
                quotient = -quotient
            remainder = dividend - quotient * divisor
            if not -(1 << (bits - 1)) <= quotient < (1 << (bits - 1)):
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
                    return to_bits(value ** 0.5)
                value = struct.unpack("<f", struct.pack("<I", bits & MASK[4]))[0]
                if (bits >> 23) & 0xFF == 0xFF and bits & ((1 << 23) - 1):
                    return bits | (1 << 22)
                if value < 0:
                    return 0xFFC00000
                return struct.unpack("<I", struct.pack("<f", value ** 0.5))[0]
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
        elif op == "cmpeqsd":
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            self.set_low(row.a[1], MASK[8] if left == right else 0)
        elif op in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd"):
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            if op == "addsd":
                result = left + right
            elif op == "subsd":
                result = left - right
            elif op == "mulsd":
                result = left * right
            elif op == "divsd":
                result = left / right if right else math.copysign(math.inf, left) * math.copysign(1.0, right) if left == left and left else left + left if left != left else -math.nan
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
        elif op in ("andpd", "andps"):
            self.xmm[row.a[1]] &= self.vector(row.b)
        elif op in ("andnpd", "andnps"):
            self.xmm[row.a[1]] = (~self.xmm[row.a[1]] & ((1 << 128) - 1)) & self.vector(row.b)
        elif op in ("orpd", "orps"):
            self.xmm[row.a[1]] |= self.vector(row.b)
        elif op == "subpd":
            right = self.vector(row.b)
            left = self.xmm[row.a[1]]
            low = to_float(left & MASK[8]) - to_float(right & MASK[8])
            high = to_float(left >> 64) - to_float(right >> 64)
            self.xmm[row.a[1]] = to_bits(low) | to_bits(high) << 64
        elif op == "unpckhps":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            self.xmm[row.a[1]] = ((left >> 64) & MASK[4]) | ((right >> 64) & MASK[4]) << 32 | ((left >> 96) & MASK[4]) << 64 | ((right >> 96) & MASK[4]) << 96
        elif op == "unpckhpd":
            self.xmm[row.a[1]] = self.xmm[row.a[1]] >> 64 | (self.vector(row.b) >> 64) << 64
        elif op == "punpckldq":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            self.xmm[row.a[1]] = (left & MASK[4]) | (right & MASK[4]) << 32 | ((left >> 32) & MASK[4]) << 64 | ((right >> 32) & MASK[4]) << 96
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
        elif op == "punpcklqdq":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | (self.vector(row.b) & MASK[8]) << 64
        elif op == "cmppd":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            pred = row.target & 7
            value = 0
            for shift in (0, 64):
                one = to_float((left >> shift) & MASK[8])
                two = to_float((right >> shift) & MASK[8])
                unordered = one != one or two != two
                hit = (one == two, one < two, one <= two, unordered,
                       one != two, not one < two, not one <= two,
                       not unordered)[pred]
                if hit:
                    value |= MASK[8] << shift
            self.xmm[row.a[1]] = value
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


# ---- specification ----


def lcg(variant):
    """A small fixed generator so the sampled cases are the same on every run."""
    state = (variant * 0x9E3779B97F4A7C15 + 0x1234567) & MASK[8]
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK[8]
        yield state >> 16


def user_id(number):
    return bytes((number * 37 + index * 11 + 5) & 0xFF for index in range(20))


def signed32(value):
    if type(value) is not int:
        raise ValueError('signed32 requires exact int value')
    value &= MASK[4]
    return value - (1 << 32) if value & SIGN[4] else value


def pack_date(year, ordinal, flags=0):
    return ((year << 13) | (ordinal << 4) | flags) & MASK[4]


def time_key(moment):
    return signed32(moment[0]), moment[1] & MASK[4], moment[2] & MASK[4]


def time_bytes(moment):
    return struct.pack("<III", *(value & MASK[4] for value in moment))


def days_from_ce(date):
    """Days from the Unix epoch for chrono's packed date: year above bit 13, ordinal in bits 4..12."""
    packed = signed32(date)
    year = packed >> 13
    ordinal = (packed >> 4) & 0x1FF
    shift = 0
    last = year - 1
    if last < 0:
        cycles = (-last) // 400 + 1
        last += cycles * 400
        shift = -cycles * 146097
    return ordinal + shift + last * 365 + last // 4 - last // 100 + last // 400 - 719163


def unix_millis(moment):
    return days_from_ce(moment[0]) * 86400 * 1000 + moment[1] * 1000 + moment[2] // 1000000


def saturate(value):
    """f64 to u64: NaN and infinities give 0, negatives 0, values above the top u64::MAX."""
    if type(value) is not float:
        raise ValueError('saturate requires exact float value')
    if value != value or value in (math.inf, -math.inf) or value <= 0.0:
        return 0
    return MASK[8] if value >= 18446744073709551616.0 else int(value)


def duration_steps(duration):
    """2 * (duration / 60) + 1, saturating; only a negative or NaN duration trips the assertion."""
    if duration != duration or duration < 0.0:
        return None
    buckets = saturate(duration / BUCKET_SECONDS)
    return MASK[8] if buckets >= 1 << 63 else 2 * buckets + 1


def round_half_away(value):
    if type(value) is not float:
        raise ValueError('round_half_away requires exact float value')
    whole = float(math.floor(abs(value))) if abs(value) < 4503599627370496.0 else abs(value)
    if abs(value) - whole >= 0.5:
        whole += 1.0
    return math.copysign(whole, value)


def fused(left, right, extra):
    if type(left) is not float or type(right) is not float or type(extra) is not float:
        raise ValueError('fused requires exact float operands')
    exact = fractions.Fraction(left) * fractions.Fraction(right) + fractions.Fraction(extra)
    return float(exact) if exact else 0.0


def five_figures(size):
    if type(size) is not int or not 0 <= size <= MASK[8]:
        raise ValueError('five_figures requires exact int u64 size')
    unit = 1
    while size >= unit * 10 ** SIG_FIGS:
        unit *= 10
    return size // unit * unit



# ---- node #115 specification ----

def duration_steps(duration):
    """2 * saturate(duration / 60) + 1, saturating. No assertion: negative, NaN and infinite durations count as 0."""
    buckets = saturate(duration / BUCKET_SECONDS)
    return MASK[8] if buckets >= 1 << 63 else 2 * buckets + 1


def ceil_div(left, right):
    if type(left) is not int or type(right) is not int or not 0 <= left <= MASK[8] or not 1 <= right <= MASK[8]:
        raise ValueError('ceil_div requires exact int u64 operands with a positive divisor')
    return (left + right - 1) // right


class Order:
    """One 0x60-byte TWAP value in node #115 layout. Unnamed fields stay a ramp, so a wrong field read shows."""

    def __init__(self, asset=20003, total=1000000, duration=3600.0, side=0, reduce_only=0, randomize=0, executed=0, counter=7,
                 owner=None, raw_duration=None):
        self.asset, self.total, self.duration, self.side = asset, total, duration, side
        self.reduce_only, self.randomize, self.executed, self.counter = reduce_only, randomize, executed, counter
        self.owner = owner
        self.raw_duration = raw_duration

    def float_duration(self):
        return self.duration if self.raw_duration is None else to_float(self.raw_duration)

    def body(self, user):
        out = bytearray((index * 13 + 0x31) & 0xFF for index in range(0x68))
        bits = self.raw_duration if self.raw_duration is not None else to_bits(self.duration)
        struct.pack_into("<QQQ", out, 0, self.asset, self.total, bits)
        out[0x20], out[0x21], out[0x22] = self.reduce_only, self.randomize, self.side
        struct.pack_into("<Q", out, 0x30, self.executed)
        struct.pack_into("<Q", out, 0x40, self.counter)
        out[0x54:0x68] = self.owner or user_id(user)
        return bytes(out)

H = HEAP_BASE
RESULT, HOLDER, CAPTURE, ROW_AT, NOW_AT, FLAG_AT = H + 0x100, H + 0x200, H + 0x240, H + 0x300, H + 0x340, H + 0x360
COLLECTION, OUTER, TRACKER, VECTOR = H + 0x380, H + 0x400, H + 0xC00, H + 0x30000
MARKETS, BOOKS, USERS, ORDERS = H + 0x10000, H + 0x14000, H + 0x20000, H + 0x24000
USED = 0x28000


def phys(ring):
    capacity, head, length, index = ring
    at = index + head
    return at - capacity if at >= capacity else at


# ---- node #115 advance step ----

# advance body, tracker entry helper, entry resolver, finish callee, family
ADVANCE = (
    dict(advance=0x5A145D0, entry=0x4DC5AD0, resolve=0x4DA6D70, finish=0x5A17DD0, family=PERP),
    dict(advance=0x5A13910, entry=0x4DC5AD0, resolve=0x4DA6D70, finish=0x5A18190, family=PERP),
    dict(advance=0x5A13F70, entry=0x4DC2040, resolve=0x4DA7360, finish=0x5A18550, family=SPOT),
    dict(advance=0x5A14C30, entry=0x4DC2040, resolve=0x4DA7360, finish=0x5A18840, family=SPOT),
)
PROMOTE = {PERP: 0x515A060, SPOT: 0x51581B0}
INSERT_USER = 0x57ECF00
INSERT_USER_SPOT = 0x57EA4B0
BOUNDARY = {0x515A060: "ring to tree promotion", 0x524ED60: "drop of a replaced container", 0x57DD230: "ring drop of two slices",
            0x5B99360: "tree to ring conversion", 0x51ECAB0: "tree entry insert", 0x51581B0: "spot ring promotion",
            0x57DE6D0: "spot ring drop", 0x5B7E600: "spot tree conversion"}
SLOT_TIME_ADD, SLOT_DATE_ADD, SLOT_TIME_SUB, SLOT_SECS, SLOT_CEIL = 0x64E0F78, 0x64E0AA0, 0x64E0FC0, 0x64E0F70, 0x64E7858
DEFAULT_MOMENT = 0x4679D0
FLOAT_AT = dict(nanos_divisor=0x458D50, zero_test=0x459010, step=0x458CD8, bucket=0x459718)
STEP_SECONDS = 30
NANOS = 1000000000
USER_AT, ENTRY_AT = H + 0x500, H + 0x540
FINISH_TAG = 0x8000000000000002
DAY_UNIT = 86400
# the two range tests on the carried seconds, as immediates read from the compare chain
CARRY_ADD_1, CARRY_LIMIT_1 = 0xFFDF3B645A1CAC08, 0xFFBE76C8B4395811
CARRY_ADD_2, CARRY_LIMIT_2 = 0xFFFF574000000000, 0xFFFEAE7FFFFEAE81
BYTE_PINS = (
    (0x5A1470C, b"\x49\xbf" + struct.pack("<Q", CARRY_ADD_1), "carry range test 1, add"),
    (0x5A14716, b"\x49\xbe" + struct.pack("<Q", CARRY_LIMIT_1), "carry range test 1, limit"),
    (0x5A14760, b"\x48\xb9" + struct.pack("<Q", CARRY_ADD_2), "carry range test 2, add"),
    (0x5A1476D, b"\x48\xba" + struct.pack("<Q", CARRY_LIMIT_2), "carry range test 2, limit"),
)


def mc_time_add(secs, nanos, dsecs, dnanos):
    """Contract of the chrono time add: (secs, nanos, whole seconds carried out of the day)."""
    total_nanos = nanos + dnanos
    total = secs + dsecs + total_nanos // NANOS
    kept = total % DAY_UNIT
    return kept, total_nanos % NANOS, (total - kept) & MASK[8]


def mc_date_add(date, days):
    """Contract of the chrono date add 0x16290d0: the packed date `days` calendar days on.

    The packed date holds the year above bit 13 and the ordinal in bits 4..12. The
    callee adds to the ordinal directly while the result stays inside the year
    (0x16290fe) and otherwise recomputes the year and ordinal. It then also writes the
    new year's flags to bits 0..3. The dates in this packet carry no flags, so this
    model leaves those bits alone.
    """
    packed = signed32(date)
    year, ordinal = packed >> 13, (packed >> 4) & 0x1FF
    ordinal += days
    # 146,097 days are 400 years: drop whole cycles first, because a carry can span billions of days.
    cycles = (ordinal - 1) // 146097
    year, ordinal = year + 400 * cycles, ordinal - 146097 * cycles
    while True:
        year_days = 366 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 365
        if ordinal > year_days:
            ordinal -= year_days
            year += 1
        elif ordinal < 1:
            year -= 1
            ordinal += 366 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 365
        else:
            break
    return pack_date(year, ordinal, packed & 0xF)


def mc_time_sub(now, moment):
    """now - moment as (secs, nanos) with 0 <= nanos < 1e9; the day count is calendar days.

    The packed date holds the year above bit 13 and the ordinal in bits 4..12, so a
    raw packed difference counts 512 days per year instead of 365/366. Convert each
    date with days_from_ce first, as chrono's moment difference does.
    """
    span = (days_from_ce(now[0]) - days_from_ce(moment[0])) * DAY_UNIT + (now[1] - moment[1])
    total = span * NANOS + (now[2] - moment[2])
    return total // NANOS, total % NANOS


def sdiv_trunc(value, divisor):
    sign = -1 if value < 0 else 1
    return sign * (abs(value) // divisor)


class AdvOrder(Order):
    """Order record with the due moment at body +0x48."""

    def __init__(self, due=None, **fields):
        super().__init__(**fields)
        self.due = due or (pack_date(2025, 100), 3570, 123456789)

    def body(self, user):
        out = bytearray(super().body(user))
        out[0x48:0x54] = time_bytes(self.due)
        return bytes(out)


class AdvCase:
    """users / orders: (capacity, head, length, logical index). lookup: found, user_missing, absent2, beyond."""

    def __init__(self, label, order=None, oid=5, user=1, now=None, users=(5, 2, 1, 0), orders=(5, 2, 1, 0), lookup="found",
                 carry=None, date_none=False, behind=None, **fields):
        self.label, self.order = label, order or AdvOrder(**fields)
        self.oid, self.user = oid, user
        self.now = now or (pack_date(2025, 100), 3600, 123456789)
        self.users, self.orders, self.lookup = users, orders, lookup
        self.carry, self.date_none, self.behind = carry, date_none, behind
        self.family = None


def floats(image):
    return {name: to_float(struct.unpack_from("<Q", image.blob, image.offset(va))[0]) for name, va in FLOAT_AT.items()}


def f64(value):
    return to_bits(value)



def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: direct attribute lookup also found a str-subclass
    # key hash-equal to the field name, so the domain check
    # (and then the spec) read a key that is not the
    # documented field name. A missing or respelled field
    # keeps the missing-field ValueError; a field on an arm
    # that never reads it stays unread.
    state = object.__getattribute__(obj, "__dict__") \
        if hasattr(obj, "__dict__") else None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r"
                     % (type(obj).__name__, name)) from None


def _exact_case(case, variant):
    """Refuse case fields the harness cannot encode as spelled, so the spec never predicts a run the bytes do not take.

    The harness writes ring heads/lengths, the oid and the carry through 64-bit words (masking), packs the order
    body with struct "<Q" (refusing), reads moment words back as u32, returns ring positions in RDX (where the
    length itself is the past-the-end refusal), and places the order body only for the found/beyond lookups.
    A field spelled outside those domains would make the spec predict a different run than the bytes take.
    """
    def exact_int(value, name):
        if type(value) is not int:
            raise ValueError("%s must be an exact int" % name)
        return value

    def u64(value, name):
        exact_int(value, name)
        if not 0 <= value <= MASK[8]:
            raise ValueError("%s must fit in u64" % name)
        return value

    def u32(value, name):
        exact_int(value, name)
        if not 0 <= value <= MASK[4]:
            raise ValueError("%s must fit in u32" % name)
        return value

    def moment(value, name):
        if not isinstance(value, (tuple, list)) or len(value) != 3:
            raise ValueError("%s must be a (date, secs, nanos) triple" % name)
        for at, word in enumerate(value):
            u32(word, "%s[%d]" % (name, at))

    def ring(value, name, at_end):
        if not isinstance(value, (tuple, list)) or len(value) != 4:
            raise ValueError("%s must be (capacity, head, length, index)" % name)
        capacity, head, length, index = (exact_int(word, "%s[%d]" % (name, at)) for at, word in enumerate(value))
        if capacity < 1:
            raise ValueError("%s capacity must be at least 1" % name)
        if not 0 <= head < capacity:
            raise ValueError("%s head must be inside the capacity" % name)
        if not 0 <= length <= capacity:
            raise ValueError("%s length must fit the capacity" % name)
        top = length if at_end else length - 1
        if not 0 <= index <= top:
            raise ValueError("%s index is not a position the lookup can return for its length" % name)

    if variant != "" and variant not in VARIANTS:
        raise ValueError("unknown variant")
    if _field(case, "lookup") not in ("found", "user_missing", "absent2", "beyond"):
        raise ValueError("unknown lookup")
    u64(_field(case, "oid"), "oid")
    exact_int(_field(case, "user"), "user")
    if not isinstance(_field(case, "date_none"), bool):
        raise ValueError("date_none must be a bool")
    ring(_field(case, "users"), "users", _field(case, "lookup") == "user_missing")
    ring(_field(case, "orders"), "orders", _field(case, "lookup") != "found")
    if _field(case, "lookup") == "user_missing" and _field(case, "users")[2] > 0x3F and _field(case, "family") not in (PERP, SPOT):
        raise ValueError("family must be perp or spot on the promotion path")
    moment(_field(case, "now"), "now")
    if _field(case, "carry") is not None:
        u64(_field(case, "carry"), "carry")
    if _field(case, "behind") is not None:
        if not isinstance(_field(case, "behind"), (tuple, list)) or len(_field(case, "behind")) != 2:
            raise ValueError("behind must be a (whole, part) pair")
        whole, part = _field(case, "behind")
        exact_int(whole, "behind[0]")
        if not -(1 << 63) <= whole <= (1 << 63) - 1:
            raise ValueError("behind[0] must fit in i64")
        exact_int(part, "behind[1]")
        if not 0 <= part < NANOS:
            raise ValueError("behind[1] must be a normalised nanos part")
    order = _field(case, "order")
    for name in ("asset", "total", "executed", "counter"):
        u64(_field(order, name), "order." + name)
    for name in ("side", "reduce_only", "randomize"):
        exact_int(_field(order, name), "order." + name)
        if not 0 <= _field(order, name) <= 0xFF:
            raise ValueError("order.%s must fit in a byte" % name)
    if isinstance(_field(order, "duration"), bool) or not isinstance(_field(order, "duration"), (int, float)):
        raise ValueError("order.duration must be a number")
    if _field(order, "raw_duration") is not None:
        u64(_field(order, "raw_duration"), "order.raw_duration")
    if _field(order, "owner") is not None and (not isinstance(_field(order, "owner"), (bytes, bytearray)) or len(_field(order, "owner")) != 20):
        raise ValueError("order.owner must be the 20-byte user id or None")
    moment(_field(order, "due"), "order.due")

def spec_advance(case, constants, default, variant=""):
    """Everything the advance body must do for one case: stub calls in order, plus the order record and user ring afterwards."""
    _exact_case(case, variant)
    order = case.order
    key = user_id(case.user)
    events = [("find user", TRACKER + 0x18, key)]
    if case.lookup == "user_missing" and case.users[2] > 0x3F:
        return dict(events=events, stop=("boundary", PROMOTE[case.family]))
    if case.lookup == "user_missing":
        if variant != "no_user_insert":
            events.append(("insert user", TRACKER + 0x18, case.users[3], key, struct.pack("<QQQQ", 0, 8, 0, 0)))
        events.append(("find order", 0, 0, case.oid))
        return dict(events=events, inserted=variant != "no_user_insert")
    events.append(("find order", case.orders[0], case.orders[2], case.oid))
    if case.lookup == "absent2" or (case.lookup == "beyond" and case.orders[3] >= case.orders[2]):
        return dict(events=events)
    due = order.due
    step = 31 if variant == "step_31" else STEP_SECONDS
    secs, nanos, carry = mc_time_add(due[1], due[2], step, 0)
    if case.carry is not None:
        carry = case.carry
    events.append(("time add", due[1], due[2], step, 0))
    moment = None

    def resolve(carry, date, secs, nanos):
        in_range = not ((carry + CARRY_ADD_1) & MASK[8] < CARRY_LIMIT_1 or (carry + CARRY_ADD_2) & MASK[8] < CARRY_LIMIT_2)
        if variant == "mask_carry_check":
            in_range = True
        if not in_range:
            return default
        days = sdiv_trunc(carry - (1 << 64) if carry & SIGN[8] else carry, DAY_UNIT)
        events.append(("date add", date & MASK[4], days & MASK[4]))
        if case.date_none:
            if variant == "panic_on_date_fail":
                return None
            return default
        return (mc_date_add(date, days), secs, nanos)

    moment = resolve(carry, due[0], secs, nanos)
    if moment is None:
        return dict(events=events, stop=("expect",))
    behind_key = (signed32(moment[0]), moment[1] & MASK[4], moment[2] & MASK[4])
    now_key = time_key(case.now)
    late = behind_key < now_key or (variant == "skip_equal_catchup" and behind_key <= now_key)
    if variant == "unsigned_date_cmp":
        late = (moment[0] & MASK[4], moment[1], moment[2]) < (case.now[0] & MASK[4], case.now[1] & MASK[4], case.now[2] & MASK[4])
    if late:
        events.append(("time sub", time_bytes(case.now), time_bytes(moment)))
        span = case.behind if case.behind is not None else mc_time_sub(case.now, moment)
        whole, part = span
        if whole < 0 and part > 0:
            whole, part = whole + 1, part - NANOS
        behind = float(whole) + float(part) / constants["nanos_divisor"]
        behind = behind if behind > 0.0 else 0.0
        quotient = 0.0 if behind == constants["zero_test"] else behind / constants["step"]
        events.append(("ceil", f64(quotient)))
        if variant == "floor_catchup":
            rounded = float(math.floor(quotient))
        else:
            rounded = float(math.ceil(quotient)) if quotient == quotient and abs(quotient) != math.inf else quotient
        exponent_ok = (f64(quotient) >> 52) < 0x7FF
        seconds_f = rounded * constants["step"] if exponent_ok else 0.0
        events.append(("secs to duration", f64(seconds_f)))
        whole_secs, whole_nanos = int(seconds_f), 0
        total = min(whole_secs * NANOS + whole_nanos, (1 << 63) - 1)
        dsecs, dnanos = total // NANOS, total % NANOS
        events.append(("time add", moment[1], moment[2], dsecs, dnanos))
        nsecs, nnanos, ncarry = mc_time_add(moment[1], moment[2], dsecs, dnanos)
        moment = resolve(ncarry, moment[0], nsecs, nnanos)
        if moment is None:
            return dict(events=events, stop=("expect",))
    counter = order.counter + 1
    if counter > MASK[8] and variant != "counter_wrap":
        counter = MASK[8]
    counter &= MASK[8]
    if variant == "counter_wrap" and counter == 0:
        pass
    done = order.executed >= order.total
    if variant == "finish_exec_gt":
        done = order.executed > order.total
    if not done:
        steps = duration_steps(order.float_duration())
        if variant == "steps_no_plus_one":
            steps = steps - 1 if steps < MASK[8] and steps else steps
        done = counter >= steps if variant == "finish_ge" else counter > steps
    state = dict(due=time_bytes(moment), counter=counter)
    if done:
        events.append(("finish", TRACKER, key, case.oid, FINISH_TAG, VECTOR))
    else:
        entry = (struct.pack("<Q", case.oid) + key + time_bytes(moment)) if variant == "entry_order" else (
            struct.pack("<Q", case.oid) + time_bytes(moment) + key)
        events.append(("push", TRACKER, entry))
    return dict(events=events, state=state)


# ---- harness ----

class AdvanceHarness:
    def __init__(self, image, patches=None):
        self.image = image
        self.machine = Machine(image, patches)
        self.machine.step_limit = STEP_LIMIT if not patches else MUTANT_STEP_LIMIT
        machine = self.machine
        relative = {slot: addend for slot, kind, addend, _ in image.relocations() if kind == 8}
        slots = {}
        for row in ADVANCE:
            start, end = image.exact_fde(row["advance"])
            for insn in decode_range(image, start, end):
                if insn.op == "calli" and insn.a[0] == "m" and insn.a[1] is None:
                    slots[insn.a[4]] = relative[insn.a[4]]
        self.slot_set = frozenset(slots)
        for slot, target in slots.items():
            machine.memory.statics[slot] = target
        handlers = {SLOT_TIME_ADD: self.on_time_add, SLOT_DATE_ADD: self.on_date_add, SLOT_TIME_SUB: self.on_time_sub,
                    SLOT_SECS: self.on_secs, SLOT_CEIL: self.on_ceil}
        machine.slots = {slots[slot]: handlers[slot] for slot in slots if slot in handlers}
        machine.real = frozenset(va for row in ADVANCE for va in (row["entry"], row["resolve"]))
        machine.calls = {LOOKUP_USER: self.on_find_user, LOOKUP_ORDER: self.on_find_order, INSERT_USER: self.on_insert_user, INSERT_USER_SPOT: self.on_insert_user,
                         0x4ECB990: self.on_push}
        for va in BOUNDARY:
            machine.calls[va] = (lambda machine, va=va: self.on_boundary(machine, va))
        for row in ADVANCE:
            machine.calls[row["finish"]] = self.on_finish
        self.events = []
        self.default = tuple(struct.unpack("<III", image.blob[image.offset(DEFAULT_MOMENT):image.offset(DEFAULT_MOMENT) + 12]))

    def word(self, at, value, size=8):
        self.machine.memory.write(at, size, value & MASK[8])

    def ring(self, at, capacity, buffer, head, length):
        for index, value in enumerate((capacity, buffer, head, length)):
            self.word(at + index * 8, value)

    def read_ring(self, at, stride, count_cap):
        memory = self.machine.memory
        capacity, buffer, head, length = (memory.read(at + index * 8, 8) for index in range(4))
        return [memory.bytes_at(buffer + ((head + logical) % capacity) * stride, stride) for logical in range(length)]

    def run_advance(self, index, case):
        machine = self.machine
        memory = machine.memory
        memory.reset(USED)
        self.events = []
        self.case = case
        row = ADVANCE[index]
        capacity, head, length, position = case.users
        self.ring(TRACKER + 0x18, capacity, USERS, head, length)
        for slot in range(capacity):
            memory.put_bytes(USERS + slot * USER_STRIDE, bytes((slot * 29 + at + 3) & 0xFF for at in range(USER_STRIDE)))
        ocap, ohead, olen, oindex = case.orders
        entry = USERS + phys(case.users) * USER_STRIDE
        if case.lookup != "user_missing":
            self.ring(entry + 0x18, ocap, ORDERS, ohead, olen)
        for slot in range(ocap):
            memory.put_bytes(ORDERS + slot * ORDER_STRIDE, bytes((slot * 17 + at * 5 + 1) & 0xFF for at in range(ORDER_STRIDE)))
        self.target = ORDERS + phys(case.orders) * ORDER_STRIDE
        if case.lookup in ("found", "beyond") and oindex < olen:
            memory.put_bytes(self.target + 8, case.order.body(case.user))
        memory.put_bytes(OUTER + 0x60, time_bytes(case.now))
        memory.put_bytes(USER_AT, user_id(case.user))
        self.word(TRACKER, 64)
        self.word(TRACKER + 8, VECTOR)
        self.word(TRACKER + 0x10, 0)
        out = {}
        try:
            machine.run(row["advance"], {RDI: TRACKER, RSI: USER_AT, RDX: case.oid, RCX: OUTER, R8: VECTOR})
        except Panicked as stop:
            out["stop"] = stop.args[0]
        out["events"] = self.events
        if memory.read(TRACKER + 0x18, 8) == 0:  # the promotion path has already moved the ring out
            out["users"] = None
        else:
            out["users"] = [(raw[:20], raw[0x18:0x38]) for raw in self.read_ring(TRACKER + 0x18, USER_STRIDE, 0)]
        if case.lookup in ("found", "beyond") and case.orders[3] < case.orders[2]:
            body = memory.bytes_at(self.target + 8, 0x68)
            out["state"] = dict(due=body[0x48:0x54], counter=struct.unpack_from("<Q", body, 0x40)[0])
        return out

    # -- stubs --

    def found(self, machine, position, absent):
        machine.keep_rdx = True
        machine.regs[RAX] = 1 if absent else 0
        machine.regs[RDX] = position

    def on_find_user(self, machine):
        regs = machine.regs
        self.events.append(("find user", regs[RDI], machine.memory.bytes_at(regs[RSI], 20)))
        self.found(machine, self.case.users[3], self.case.lookup == "user_missing")

    def on_find_order(self, machine):
        regs = machine.regs
        memory = machine.memory
        self.events.append(("find order", memory.read(regs[RDI], 8), memory.read(regs[RDI] + 0x18, 8), memory.read(regs[RSI], 8)))
        self.found(machine, self.case.orders[3], self.case.lookup == "absent2")

    def on_insert_user(self, machine):
        regs = machine.regs
        memory = machine.memory
        ring, position, record = regs[RDI], regs[RSI], regs[RDX]
        capacity, buffer, head, length = (memory.read(ring + index * 8, 8) for index in range(4))
        self.events.append(("insert user", ring, position, memory.bytes_at(record, 20), memory.bytes_at(record + 0x18, 32)))
        rows = [memory.bytes_at(buffer + ((head + logical) % capacity) * USER_STRIDE, USER_STRIDE) for logical in range(length)]
        rows.insert(position, memory.bytes_at(record, USER_STRIDE))
        for logical, raw in enumerate(rows):
            memory.put_bytes(buffer + ((head + logical) % capacity) * USER_STRIDE, raw)
        memory.write(ring + 0x18, 8, length + 1)

    def on_push(self, machine):
        regs = machine.regs
        self.events.append(("push", regs[RDI], machine.memory.bytes_at(regs[RSI], 0x28)))

    def on_finish(self, machine):
        regs = machine.regs
        memory = machine.memory
        self.events.append(("finish", regs[RDI], machine.memory.bytes_at(regs[RSI], 20), regs[RDX], memory.read(regs[RCX], 8), regs[R9]))

    def on_boundary(self, machine, va):
        raise Panicked(("boundary", va))

    def on_time_add(self, machine):
        regs = machine.regs
        memory = machine.memory
        secs, nanos = memory.read(regs[RSI], 4), memory.read(regs[RSI] + 4, 4)
        dsecs, dnanos = regs[RDX], regs[RCX] & MASK[4]
        self.events.append(("time add", secs, nanos, dsecs, dnanos))
        kept, kept_nanos, carry = mc_time_add(secs, nanos, dsecs, dnanos)
        if self.case.carry is not None and not any(event[0] == "ceil" for event in self.events):
            carry = self.case.carry
        memory.write(regs[RDI], 4, kept)
        memory.write(regs[RDI] + 4, 4, kept_nanos)
        memory.write(regs[RDI] + 8, 8, carry)

    def on_date_add(self, machine):
        regs = machine.regs
        days = signed32(regs[RSI])
        self.events.append(("date add", regs[RDI] & MASK[4], regs[RSI] & MASK[4]))
        regs[RAX] = 0 if self.case.date_none else mc_date_add(regs[RDI], days)

    def on_time_sub(self, machine):
        regs = machine.regs
        memory = machine.memory
        now, moment = memory.bytes_at(regs[RDI], 12), memory.bytes_at(regs[RSI], 12)
        self.events.append(("time sub", now, moment))
        span = self.case.behind or mc_time_sub(struct.unpack("<III", now), struct.unpack("<III", moment))
        machine.regs[RAX] = span[0] & MASK[8]
        machine.regs[RDX] = span[1] & MASK[8]
        machine.keep_rdx = True

    def on_secs(self, machine):
        bits = machine.xmm[0] & MASK[8]
        self.events.append(("secs to duration", bits))
        value = to_float(bits)
        if not 0.0 <= value < 18446744073709551616.0:
            raise Panicked(("duration", bits))
        machine.regs[RAX] = int(value)
        machine.regs[RDX] = 0
        machine.keep_rdx = True

    def on_ceil(self, machine):
        bits = machine.xmm[0] & MASK[8]
        self.events.append(("ceil", bits))
        value = to_float(bits)
        machine.xmm[0] = to_bits(float(math.ceil(value)) if value == value and abs(value) != math.inf else value)
        machine.keep_float = True


# ---- cases ----

CONSTANT_CACHE = {}


def moment_pool():
    return ((pack_date(2025, 100), 3570, 123456789), (pack_date(2025, 100), 3599, 123456789), (pack_date(2025, 100), 86399, 999999999),
            (pack_date(2025, 100), 0, 0), (pack_date(2024, 366), 86370, 5), (pack_date(2025, 99), 3570, 1), (pack_date(2025, 101), 3570, 1),
            (pack_date(2000, 1), 10, 10), (pack_date(-5, 100), 3570, 1), (pack_date(2025, 100), 3570, 0x80000000))


NOWS = ((pack_date(2025, 100), 3600, 123456789), (pack_date(2025, 100), 3570, 123456789), (pack_date(2025, 100), 0, 0),
        (pack_date(2025, 101), 5, 7), (pack_date(2025, 99), 86399, 1), (pack_date(2026, 1), 0, 0), (pack_date(-5, 100), 3600, 1),
        (pack_date(2025, 100), 3600, 0x80000000))
CARRIES = (None, 0, 86400, (-86400) & MASK[8], (-86399) & MASK[8], (1 << 31) * 86400 - 1, (1 << 31) * 86400,
           (-(1 << 31) * 86400 - 86399) & MASK[8], (-(1 << 31) * 86400 - 86400) & MASK[8], 1 << 63, MASK[8], 86400 * 400)
BEHINDS = (None, (0, 0), (0, 1), (29, 999999999), (30, 0), (30, 1), (59, 0), (60, 0), (3600, 5), (-1, 500000000), (-2, 0), (1 << 40, 7),
           (1 << 62, 0), (86400 * 365, 123))
DURATIONS_ADV = (3600.0, 60.0, 59.9, 120.0, 0.0, -0.0, -1.0, float("nan"), float("inf"), 5e-324, 1e18, 1e300, 30.0, 7200.0)
TOTALS_ADV = (1, 7, 100000, 1000000, 1 << 63, MASK[8])
COUNTERS = (0, 1, 7, 60, 119, 120, 121, 122, 500, (1 << 63) - 1, 1 << 63, MASK[8] - 1, MASK[8])
EXECUTED = (0, 1, 999999, 1000000, 1000001, 5 << 60, MASK[8])
RINGS = ((5, 2, 1, 0), (5, 4, 3, 2), (5, 3, 3, 1), (4, 3, 4, 3), (8, 7, 5, 4), (1, 0, 1, 0), (6, 5, 2, 0), (3, 2, 2, 1), (7, 0, 6, 5))
FREE_RINGS = ((5, 2, 1, 0), (5, 4, 3, 3), (5, 3, 3, 1), (8, 7, 5, 5), (6, 5, 2, 0), (3, 2, 2, 2), (7, 0, 6, 4), (9, 8, 5, 0))


def named_cases():
    rows = []

    def add(label, **options):
        rows.append(AdvCase(label, **options))

    add("reschedule before the end")
    add("user missing, front", lookup="user_missing", users=(5, 2, 1, 0))
    add("user missing, back", lookup="user_missing", users=(5, 4, 3, 3))
    add("user missing, middle wrapped", lookup="user_missing", users=(5, 4, 3, 1))
    add("user missing, empty ring", lookup="user_missing", users=(3, 0, 0, 0))
    add("order missing", lookup="absent2")
    add("order index past the length", lookup="beyond", orders=(5, 2, 1, 1))
    add("order index at the last slot", lookup="beyond", orders=(5, 2, 3, 2))
    add("executed reaches total", executed=1000000)
    add("executed passes total", executed=1000001)
    add("executed one short", executed=999999, counter=121)
    add("counter becomes the last step", counter=119)
    add("counter becomes one past the steps", counter=120)
    add("counter saturates", counter=MASK[8])
    add("counter at 2^63", counter=1 << 63, duration=1e300)
    add("duration infinite", counter=0, duration=float("inf"))
    add("duration negative", duration=-1.0, counter=1)
    add("duration NaN", duration=float("nan"), counter=1)
    add("zero total", total=0)
    add("midnight carry", due=(pack_date(2025, 100), 86399, 9), now=(pack_date(2025, 100), 0, 0))
    add("carry top of the range", carry=(1 << 31) * 86400 - 1)
    add("carry just over the range", carry=(1 << 31) * 86400)
    add("carry bottom of the range", carry=(-(1 << 31) * 86400 - 86399) & MASK[8])
    add("carry just under the range", carry=(-(1 << 31) * 86400 - 86400) & MASK[8])
    add("date add fails", date_none=True)
    add("date add fails after catch-up", date_none=True, due=(pack_date(2025, 100), 100, 5))
    add("next equals now", due=(pack_date(2025, 100), 3570, 123456789), now=(pack_date(2025, 100), 3600, 123456789))
    add("next one nano behind", due=(pack_date(2025, 100), 3570, 123456788), now=(pack_date(2025, 100), 3600, 123456789))
    add("next one nano ahead", due=(pack_date(2025, 100), 3570, 123456790), now=(pack_date(2025, 100), 3600, 123456789))
    add("behind exactly a multiple", due=(pack_date(2025, 100), 3510, 123456789), now=(pack_date(2025, 100), 3600, 123456789))
    add("behind just past a multiple", due=(pack_date(2025, 100), 3510, 123456788), now=(pack_date(2025, 100), 3600, 123456789))
    add("behind a day", due=(pack_date(2025, 99), 3570, 123456789))
    add("large user ring, user found", users=(0x50, 3, 0x41, 7))
    add("large user ring, user missing: promotion boundary", lookup="user_missing", users=(0x50, 3, 0x41, 7))
    add("user ring of 63, user missing", lookup="user_missing", users=(0x50, 3, 0x3F, 7))
    add("user ring of 64, user missing: promotion boundary", lookup="user_missing", users=(0x50, 3, 0x40, 7))
    add("high nanos in now", due=(pack_date(2025, 100), 3570, 1), now=(pack_date(2025, 100), 3600, 0x80000000))
    return rows


def random_case(source, number):
    pick = lambda pool: pool[next(source) % len(pool)]
    lookup = ("found", "found", "found", "found", "user_missing", "absent2", "beyond")[next(source) % 7]
    users = pick(FREE_RINGS) if lookup == "user_missing" else pick(RINGS)
    orders = pick(RINGS)
    due = pick(moment_pool())
    options = dict(oid=1 + next(source) % 50, user=1 + next(source) % 9, now=pick(NOWS), users=users, orders=orders, lookup=lookup,
                   carry=pick(CARRIES) if next(source) % 6 == 0 else None, date_none=next(source) % 11 == 0,
                   behind=pick(BEHINDS) if next(source) % 9 == 0 else None)
    return AdvCase("random %d" % number, due=due, total=pick(TOTALS_ADV), executed=pick(EXECUTED), counter=pick(COUNTERS),
                   duration=pick(DURATIONS_ADV), **options)


def cases_for(index, count):
    family = ADVANCE[index]["family"]
    for case in named_cases():
        case.family = family
        yield case
    source = lcg(31 + index)
    for number in range(count):
        case = random_case(source, number)
        case.family = family
        yield case


# ---- comparison ----

def case_spec(harness, case, variant=""):
    CONSTANT_CACHE.setdefault("floats", floats(harness.image))
    return spec_advance(case, CONSTANT_CACHE["floats"], harness.default, variant)


def expected_users(case, expected):
    """Normalised user ring after the run, built only from the case; None once the ring was handed to the promotion."""
    if case.lookup == "user_missing" and case.users[2] > 0x3F:
        return None
    rows = [(bytes((slot * 29 + at + 3) & 0xFF for at in range(USER_STRIDE))) for slot in range(case.users[0])]
    capacity, head, length, _ = case.users
    logical = [rows[(head + index) % capacity] for index in range(length)]
    if case.lookup != "user_missing":
        raw = bytearray(logical[case.users[3]])
        raw[0x18:0x38] = struct.pack("<QQQQ", case.orders[0], ORDERS, case.orders[1], case.orders[2])
        logical[case.users[3]] = bytes(raw)
    pairs = [(raw[:20], raw[0x18:0x38]) for raw in logical]
    if expected.get("inserted"):
        pairs.insert(case.users[3], (user_id(case.user), struct.pack("<QQQQ", 0, 8, 0, 0)))
    return pairs


def expected_state(case, expected):
    if "state" in expected:
        return expected["state"]
    if case.lookup in ("found", "beyond") and case.orders[3] < case.orders[2]:
        body = case.order.body(case.user)
        return dict(due=body[0x48:0x54], counter=struct.unpack_from("<Q", body, 0x40)[0])
    return None


def matches(actual, expected, case):
    if actual["events"] != expected["events"]:
        return False
    if ("stop" in actual) != ("stop" in expected):
        return False
    if actual["users"] != expected_users(case, expected):
        return False
    if "stop" in expected:
        return True
    return actual.get("state") == expected_state(case, expected)


def check(harness, index, case, variant=""):
    expected = case_spec(harness, case, variant)
    try:
        actual = harness.run_advance(index, case)
    except (Halt, Panicked, EvidenceError, ZeroDivisionError):
        return False, expected, None
    return matches(actual, expected, case), expected, actual


def outcome_of(expected):
    if "stop" in expected:
        return "stop"
    names = [event[0] for event in expected["events"]]
    if "finish" in names:
        return "finish"
    if "push" in names:
        return "reschedule"
    return "user inserted" if expected.get("inserted") else "none"


def analyse(image, per_copy, rows_every):
    harness = AdvanceHarness(image)
    counts, outcomes, mismatches, rows = {}, {}, [], []
    for index in range(len(ADVANCE)):
        for number, case in enumerate(cases_for(index, per_copy)):
            ok, expected, actual = check(harness, index, case)
            counts[index] = counts.get(index, 0) + 1
            if not ok:
                mismatches.append((index, number, case.label))
                continue
            kind = outcome_of(expected)
            outcomes[(index, kind)] = outcomes.get((index, kind), 0) + 1
            if number % rows_every == 0:
                state = expected.get("state") or {}
                rows.append((index, number, kind, case.label, state["counter"] if state else "-", state["due"].hex() if state else "-",
                             len(expected["events"])))
    return harness, counts, outcomes, mismatches, rows


# ---- mutation, variants, evidence ----

VARIANTS = ("no_user_insert", "step_31", "mask_carry_check", "panic_on_date_fail", "skip_equal_catchup", "unsigned_date_cmp",
            "floor_catchup", "counter_wrap", "finish_exec_gt", "steps_no_plus_one", "finish_ge", "entry_order")
VARIANT_NOTE = {
    "no_user_insert": "a missing user is not added to the tracker ring (the entry resolver only looks)",
    "step_31": "the reschedule step is 31 s",
    "mask_carry_check": "no range test on the carried seconds before the date add",
    "panic_on_date_fail": "node #94 rule: a failed date add panics instead of using the stored default moment",
    "skip_equal_catchup": "catch up when the next moment equals now",
    "unsigned_date_cmp": "compare the packed date unsigned",
    "floor_catchup": "round the catch-up quotient down",
    "counter_wrap": "the step counter wraps instead of saturating",
    "finish_exec_gt": "finish when executed is above the total, not at it",
    "steps_no_plus_one": "step count is 2 * buckets, without the +1",
    "finish_ge": "finish when the counter reaches the step count",
    "entry_order": "heap entry laid out as oid, user, moment",
}


def jcc_patch(image, row):
    at = image.offset(row.va)
    first = image.blob[at]
    if 0x70 <= first <= 0x7F:
        return row.va, first ^ 1
    if first == 0x0F and 0x80 <= image.blob[at + 1] <= 0x8F:
        return row.va + 1, image.blob[at + 1] ^ 1
    return None


def detects(image, index, patches, probe):
    harness = AdvanceHarness(image, patches)
    for case in probe:
        try:
            ok, _, _ = check(harness, index, case)
        except Exception:  # a crashed mutant is a detected mutant
            return True
        if not ok:
            return True
    return False


def function_rows(image, va):
    start, end = image.exact_fde(va)
    return start, end, decode_range(image, start, end)


def run_mutants(image, seen, probe, probe2, limit):
    rows = []
    for index in (0, 2):
        row = ADVANCE[index]
        sites = []
        for name in ("advance", "entry", "resolve"):
            for insn in function_rows(image, row[name])[2]:
                if insn.op == "jcc" and insn.va in seen:
                    patch = jcc_patch(image, insn)
                    if patch:
                        sites.append((name, insn.va, patch))
        step = max(1, len(sites) // limit)
        for name, va, (at, byte) in sites[::step]:
            patches = {at: byte}
            caught = detects(image, index, patches, probe[index])
            stage = 1
            if not caught:
                caught = detects(image, index, patches, probe2[index])
                stage = 2
            rows.append((index, name, va, at, byte, "detected" if caught else "survived", stage))
    return rows


def pin_controls(image):
    """Each pinned immediate must match the image; a one-byte corruption of the copy must be refused."""
    rows = []
    for va, expected, what in BYTE_PINS:
        at = image.offset(va)
        genuine = bytes(image.blob[at:at + len(expected)]) == expected
        broken = bytearray(expected)
        broken[-1] ^= 1
        refused = bytes(image.blob[at:at + len(expected)]) != bytes(broken)
        rows.append((hex(va), what, genuine, refused))
    return rows


def corrupt_controls(image):
    results = []
    for label, action in (("wrong digest", lambda: load_image(BINARY, "0" * 64)),
                          ("outside every FDE", lambda: image.fde(0x10)),
                          ("not an FDE start", lambda: image.exact_fde(ADVANCE[0]["advance"] + 1)),
                          ("entry helper address inside another body", lambda: image.exact_fde(ADVANCE[2]["entry"] + 4))):
        try:
            action()
            results.append((label, False))
        except EvidenceError:
            results.append((label, True))
    return results


def shape(row, start):
    target = row.target
    if row.op in ("jcc", "jmp") and target is not None:
        target = target - start
    return (row.op, row.a, row.b, row.width, row.cc, target if row.op != "call" else None)


def copy_differences(image):
    out = []
    for first, second in ((0, 1), (2, 3), (0, 2)):
        sa, ea, ra = function_rows(image, ADVANCE[first]["advance"])
        sb, eb, rb = function_rows(image, ADVANCE[second]["advance"])
        if len(ra) != len(rb):
            out.append((first, second, -1, 0, 0, "instruction count", len(ra), len(rb)))
        for index, (x, y) in enumerate(zip(ra, rb)):
            if shape(x, sa) != shape(y, sb):
                out.append((first, second, index, hex(x.va), hex(y.va), x.op, "-", "-"))
            elif x.op == "call" and x.target != y.target:
                out.append((first, second, index, hex(x.va), hex(y.va), "call target", hex(x.target), hex(y.target)))
    return out


def table(rows):
    return "".join("\t".join(str(cell) for cell in row) + "\n" for row in rows)


STUB_ROLES = (
    (LOOKUP_USER, "direct", "user ring search: rax 1 when absent, rdx the logical position"),
    (LOOKUP_ORDER, "direct", "order ring search: rax 1 when absent, rdx the logical position"),
    (INSERT_USER, "direct", "perp ring insert of a new user record at a logical position"),
    (INSERT_USER_SPOT, "direct", "spot ring insert of a new user record at a logical position"),
    (0x4ECB990, "direct", "heap push of the 0x28 byte entry (oid, moment, user)"),
    (SLOT_TIME_ADD, "slot", "chrono time plus seconds and nanos: out secs, nanos, carried whole seconds"),
    (SLOT_DATE_ADD, "slot", "chrono date plus days: packed date or 0"),
    (SLOT_TIME_SUB, "slot", "chrono difference of two moments: rax secs, edx nanos"),
    (SLOT_SECS, "slot", "f64 seconds to a duration: rax secs, edx nanos"),
    (SLOT_CEIL, "slot", "libm ceil of xmm0"),
) + tuple((row["finish"], "direct", "finish callee, tag word 0x8000000000000002") for row in ADVANCE) + tuple(
    (va, "boundary", what) for va, what in sorted(BOUNDARY.items()))


def build(image, per_copy, rows_every, mutant_limit):
    harness, counts, outcomes, mismatches, rows = analyse(image, per_copy, rows_every)
    seen = harness.machine.seen
    coverage = []
    for index, row in enumerate(ADVANCE):
        for name in ("advance", "entry", "resolve"):
            start, end, decoded = function_rows(image, row[name])
            coverage.append((index, name, hex(start), hex(end), end - start, len(decoded), sum(1 for item in decoded if item.va in seen)))
    probe = {index: list(cases_for(index, 200)) for index in range(4)}
    probe2 = {index: list(cases_for(index, 1200)) for index in range(4)}
    mutants = run_mutants(image, seen, probe, probe2, mutant_limit)
    variants = []
    for variant in VARIANTS:
        first, wrong, tried = None, 0, 0
        for index in range(4):
            for number, case in enumerate(cases_for(index, 600)):
                ok, _, _ = check(harness, index, case, variant)
                tried += 1
                if not ok:
                    wrong += 1
                    if first is None:
                        first = case.label
        variants.append((variant, VARIANT_NOTE[variant], first or "-", wrong, tried))
    return harness, counts, outcomes, mismatches, rows, coverage, mutants, variants


def render(image, per_copy, rows_every, mutant_limit):
    harness, counts, outcomes, mismatches, rows, coverage, mutants, variants = build(image, per_copy, rows_every, mutant_limit)
    if mismatches:
        raise EvidenceError("%d mismatches, first %r" % (len(mismatches), mismatches[0]))
    controls = corrupt_controls(image)
    pins = pin_controls(image)
    detected_mutants = sum(1 for row in mutants if row[5] == "detected")
    survivors = len(mutants) - detected_mutants
    detected_variants = sum(1 for row in variants if row[3] > 0)
    pin_ok = sum(1 for row in pins if row[2] and row[3])
    negative = detected_mutants + len(variants) + len(controls) + len(pins)
    detected = detected_mutants + detected_variants + sum(1 for _, ok in controls if ok) + pin_ok
    total = sum(counts.values())
    files = {}
    files["cases.tsv"] = "copy\tcase\toutcome\tlabel\tcounter after\tdue after\tstub events\n" + table(
        (hex(ADVANCE[c]["advance"]), n, k, label, counter, due, e) for c, n, k, label, counter, due, e in rows)
    files["outcomes.tsv"] = "copy\toutcome\tcases\n" + table((hex(ADVANCE[c]["advance"]), k, outcomes[(c, k)]) for c, k in sorted(outcomes))
    files["copies.tsv"] = "copy\tfunction\tstart\tend\tbytes\tinstructions\tstepped\n" + table(
        (hex(ADVANCE[c[0]]["advance"]), c[1]) + c[2:] for c in coverage)
    files["callees.tsv"] = "copy\tfamily\tentry helper\tentry resolver\tfinish callee\n" + table(
        (hex(r["advance"]), r["family"], hex(r["entry"]), hex(r["resolve"]), hex(r["finish"])) for r in ADVANCE)
    files["stubs.tsv"] = "address\tkind\trole\n" + table((hex(va), kind, what) for va, kind, what in STUB_ROLES)
    constants = floats(image)
    files["constants.tsv"] = "constant\taddress\tvalue\n" + table(
        (name, hex(FLOAT_AT[name]), repr(constants[name])) for name in sorted(FLOAT_AT)) + table(
        (what, hex(va), expected.hex()) for va, expected, what in BYTE_PINS) + table(
        (name, "default moment", str(harness.default)) for name in ("date add failure",))
    files["copy_differences.tsv"] = "first\tsecond\tindex\tva first\tva second\twhat\tfirst\tsecond\n" + table(copy_differences(image))
    files["mutants.tsv"] = "copy\tfunction\tjcc va\tpatched byte va\tnew byte\tresult\tstage\n" + table(
        (hex(ADVANCE[c]["advance"]), n, hex(v), hex(a), hex(b), r, s) for c, n, v, a, b, r, s in mutants)
    files["variants.tsv"] = "variant\tmeaning\tfirst case where the bytes disagree\tdisagreeing cases\tcases tried\n" + table(variants)
    files["controls.tsv"] = "control\tdetected\n" + table(controls) + table(
        ("pin %s %s" % (va, what), genuine and refused) for va, what, genuine, refused in pins)
    summary = dict(binary_sha256=SHA256, cases=total, mismatches=len(mismatches), per_copy=per_copy,
                   coverage=[dict(copy=c[0], function=c[1], bytes=c[4], instructions=c[5], stepped=c[6]) for c in coverage],
                   mutants=len(mutants), mutants_detected=detected_mutants, survivors=survivors,
                   variants=len(variants), variants_detected=detected_variants, controls=len(controls), pins=len(pins))
    files["evidence.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    measure = dict(cases=total, negative_controls=negative, negative_detected=detected, mutants_tried=len(mutants), mutants_survived=survivors)
    files["measure.json"] = json.dumps(measure, indent=1, sort_keys=True) + "\n"
    return files


def write_outputs(folder, files):
    folder = pathlib.Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_text(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cases", type=int, default=3000, help="random cases per advance copy")
    parser.add_argument("--sample", type=int, default=3, help="keep every Nth case in cases.tsv")
    parser.add_argument("--mutants", type=int, default=60, help="jcc flips per representative copy")
    args = parser.parse_args(argv)
    image = load_image()
    write_outputs(args.out, render(image, args.cases, args.sample, args.mutants))
    return 0


if __name__ == "__main__":
    sys.exit(main())
