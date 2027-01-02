#!/usr/bin/env python3
"""Shared offline x86-64 interpreter for node #115 evidence tools.

Image (ELF, relocation and FDE views), decode (instruction decoder), Memory and Machine (interpreter with a stub hook table) as one module,
so a packet can say `from x86_115 import Image, Machine, decode` instead of carrying its own copy. The code is the one repeated in the merged
staking and funding tools; the instructions that only other merged tools carry are added (mulpd, maxpd, punpcklqdq on 0x14, cmppd predicate 2,
immediate shrd, mov to a high byte register) and scalar and packed double arithmetic follows the x86 NaN and zero-division rules. The module
holds no packet-specific fixture. External calls and indirect slots are served through Machine.calls and Machine.slots. The binary is never
executed; this only reads the ELF bytes. Standard library plus the shared elf_index and fde_extents parsers.

    python3 tools/re003_x86_115_check.py --out <dir>
"""

import bisect
import hashlib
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


OVERLAY_LOW = 0x64EFC80
MARK_BASE = 0x7700000000


def load_image(path=BINARY, expected=SHA256):
    blob = pathlib.Path(path).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != expected:
        raise EvidenceError("binary SHA-256 mismatch: %s" % digest)
    return Image(blob)


QUIET_BIT = 1 << 51
INDEFINITE = 0xFFF8000000000000


def fdiv(left, right):
    """Double division with the IEEE rules x86 follows: a zero divisor gives a signed infinity or NaN, never an exception."""
    if right == 0:
        if left == 0 or left != left:
            return math.nan
        return math.copysign(math.inf, math.copysign(1.0, left) * math.copysign(1.0, right))
    return left / right


def sse_arith(op, left_bits, right_bits):
    """Scalar double add/sub/mul/div on raw bits: the first NaN operand wins and is quieted, a fresh NaN is the indefinite value."""
    for bits in (left_bits, right_bits):
        if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1):
            return bits | QUIET_BIT
    left, right = to_float(left_bits), to_float(right_bits)
    if op == "add":
        result = left + right
    elif op == "sub":
        result = left - right
    elif op == "mul":
        result = left * right
    else:
        result = fdiv(left, right)
    return INDEFINITE if result != result else to_bits(result)


def to_float(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def to_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



def lane_values(value, size, total=64):
    mask = (1 << (8 * size)) - 1
    return [(value >> (8 * size * i)) & mask for i in range(total // size)]


def pack_lanes(values, size):
    mask = (1 << (8 * size)) - 1
    return sum((v & mask) << (8 * size * i) for i, v in enumerate(values))


def signed_lane(value, size):
    bits = 8 * size
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


def vec_read(machine, reg, total):
    if total <= 16:
        return machine.xmm[reg] & ((1 << (8 * total)) - 1)
    ymm = getattr(machine, "ymm", {})
    if total == 32:
        return ymm.get(reg, machine.xmm[reg]) & ((1 << 256) - 1)
    zmm = getattr(machine, "zmm", {})
    return zmm.get(reg, ymm.get(reg, machine.xmm[reg]))


def vec_write(machine, reg, total, value):
    """Write a vector register; narrower EVEX writes zero the upper
    bits, and lazy ymm/zmm state stays in sync with the xmm low half."""
    value &= (1 << (8 * total)) - 1
    if not hasattr(machine, "ymm"):
        machine.ymm = {}
    if not hasattr(machine, "zmm"):
        machine.zmm = {}
    machine.xmm[reg] = value & ((1 << 128) - 1)
    machine.ymm[reg] = value & ((1 << 256) - 1)
    machine.zmm[reg] = value
    return value


def src_read(machine, operand, total):
    if operand[0] == "x":
        return vec_read(machine, operand[1], total)
    return machine.memory.read(machine.address(operand), total)


def masked_merge(machine, reg, total, value, mask, lane_size, zeroing):
    if not hasattr(machine, "kregs"):
        machine.kregs = [0] * 8
    old = vec_read(machine, reg, total)
    lanes = lane_values(value, lane_size, total)
    old_lanes = lane_values(old, lane_size, total)
    bits = machine.kregs[mask] if mask else (1 << len(lanes)) - 1
    out = [lanes[i] if bits >> i & 1 else (0 if zeroing else old_lanes[i])
           for i in range(len(lanes))]
    return vec_write(machine, reg, total, pack_lanes(out, lane_size))


def fp_lane_value(bits, size):
    if size == 4:
        return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def fp_lane_bits(value, size):
    if size == 4:
        return struct.unpack("<I", struct.pack("<f", value))[0]
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def f16_value(bits):
    sign = -1.0 if bits >> 15 & 1 else 1.0
    exp = bits >> 10 & 31
    frac = bits & 1023
    if exp == 31:
        return math.copysign(math.inf, sign) if not frac else math.nan
    if exp == 0:
        return sign * frac / 1024.0 * 2 ** -14
    return sign * (1 + frac / 1024.0) * 2 ** (exp - 15)


def f16_bits(value):
    if value != value:
        return 0x7E00
    sign = 0x8000 if math.copysign(1.0, value) < 0 else 0
    if math.isinf(value):
        return sign | 0x7C00
    if value == 0:
        return sign
    mant, exp = math.frexp(abs(value))
    # value = mant * 2**exp with mant in [0.5, 1); normal form is
    # (1 + frac/1024) * 2**(e - 15).
    e = exp + 14
    if e >= 31:
        return sign | 0x7C00
    if e <= 0:
        frac = round(abs(value) / 2 ** -24)
        return sign | min(frac, 1023) if frac < 1024 else sign | 0x0400
    frac = round((mant * 2 - 1) * 1024)
    if frac == 1024:
        frac, e = 0, e + 1
        if e >= 31:
            return sign | 0x7C00
    return sign | e << 10 | frac


def bf16_value(bits):
    return struct.unpack("<f", struct.pack("<I", (bits & 0xFFFF) << 16))[0]


def bf16_bits(value):
    bits = struct.unpack("<I", struct.pack("<f", value))[0]
    if value != value:
        return 0x7FC0
    # Round to nearest even on the dropped low 16 bits.
    rounded = bits + 0x7FFF + (bits >> 16 & 1)
    return rounded >> 16 & 0xFFFF


def saturate(value, size, signed_out, signed_in=True):
    bits = 8 * size
    if signed_out:
        return max(-(1 << (bits - 1)), min((1 << (bits - 1)) - 1, value))
    return max(0, min((1 << bits) - 1, value))


def float_to_int(value, size, signed, truncate):
    bits = 8 * size
    lo = -(1 << (bits - 1)) if signed else 0
    hi = (1 << (bits - 1)) - 1 if signed else (1 << bits) - 1
    if value != value:
        return lo if signed else hi
    rounded = math.trunc(value) if truncate else round(value)
    if rounded < lo or rounded > hi:
        return lo if signed else hi
    return rounded


def fp_round_bits(exact, size, mode, sign=0):
    """Round an exact Fraction to float32/64 bits. mode: 0 rn, 1 rd,
    2 ru, 3 rz (the EVEX SAE rounding selector)."""
    from fractions import Fraction
    if exact == 0:
        return sign << (31 if size == 4 else 63)
    p = 24 if size == 4 else 53
    emin = -126 if size == 4 else -1022
    emax = 127 if size == 4 else 1023
    bias = 127 if size == 4 else 1023
    neg = exact < 0
    sign = 1 if neg else 0
    mag = -exact if neg else exact
    # exponent e with 1 <= mag / 2**e < 2
    e = mag.numerator.bit_length() - mag.denominator.bit_length()
    while Fraction(2) ** e > mag:
        e -= 1
    while Fraction(2) ** (e + 1) <= mag:
        e += 1
    qexp = max(e, emin) - p + 1
    scaled = mag / Fraction(2) ** qexp
    floor = scaled.numerator // scaled.denominator
    rem = scaled - floor
    if mode == 0:
        up = rem > Fraction(1, 2) or (rem == Fraction(1, 2) and floor & 1)
    elif mode == 3:
        up = False
    elif mode == 1:
        up = bool(rem) and neg
    else:
        up = bool(rem) and not neg
    mant = floor + (1 if up else 0)
    if e >= emin and mant == 1 << p:
        mant >>= 1
        e += 1
    if e > emax:
        inf = (0xFF << 23) if size == 4 else (0x7FF << 52)
        maxfin = inf - 1
        # Directed rounding away from infinity keeps max finite.
        if mode == 3 or (mode == 1 and not neg) or (mode == 2 and neg):
            return sign << (31 if size == 4 else 63) | maxfin
        return sign << (31 if size == 4 else 63) | inf
    if e < emin:
        if mant == 1 << (p - 1):
            exp_field, frac = 1, 0
        else:
            exp_field, frac = 0, mant
    else:
        exp_field, frac = e + bias, mant - (1 << (p - 1))
    if size == 4:
        return sign << 31 | exp_field << 23 | frac
    return sign << 63 | exp_field << 52 | frac


def fp_exact_bits(a, b, opcode, size, mode):
    """Exact packed FP arithmetic (58/59/5C/5D/5E/5F) rounded per SAE
    mode; a and b are Python floats holding exact lane values."""
    from fractions import Fraction
    if opcode in (0x5D, 0x5F):
        return fp_lane_bits(min(a, b) if opcode == 0x5D else max(a, b), size)
    if a != a or b != b:
        return fp_lane_bits(math.nan, size)
    if opcode == 0x5E and b == 0:
        if a == 0:
            return fp_lane_bits(math.nan, size)
        return fp_lane_bits(math.copysign(math.inf, a * b), size)
    if math.isinf(a) or math.isinf(b):
        fn = {0x58: lambda x, y: x + y, 0x59: lambda x, y: x * y,
              0x5C: lambda x, y: x - y, 0x5E: lambda x, y: x / y}[opcode]
        return fp_lane_bits(fn(a, b), size)
    fa, fb = Fraction(a), Fraction(b)
    exact = {0x58: fa + fb, 0x59: fa * fb, 0x5C: fa - fb,
             0x5E: fa / fb}[opcode]
    sign = 1 if math.copysign(1.0, a) * math.copysign(1.0, b) < 0 else 0
    return fp_round_bits(exact, size, mode, sign)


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
    # PUSH/POP stack width: 64-bit by default, 16-bit with 66, and
    # REX.W wins over 66. No 32-bit stack form exists in 64-bit mode.
    stack = 2 if opsize and not wide else 8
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

    if byte == 0x62:
        # EVEX-promoted legacy GPR instruction with extended GPRs.
        if pos != 1:
            raise EvidenceError("EVEX prefix not at start at %#x" % va)
        p0, p1, p2 = window[pos], window[pos + 1], window[pos + 2]
        pos += 3
        vex_w, vex_pp = p1 >> 7, p1 & 3
        vvvv = p1 >> 3 & 15
        rex = vex_w << 3 | (~p0 >> 7 & 1) << 2 | (~p0 >> 6 & 1) << 1 | (~p0 >> 5 & 1)
        opcode = window[pos]
        pos += 1
        width = 8 if vex_w else 4
        dest = src1 = src2 = regfield = imm_val = cc_val = dfv = 0
        membase = memidx = memscale = memdisp = 0
        sib_index4 = (window[pos] >> 6 != 3 and window[pos] & 7 == 4
                      and window[pos + 1] >> 3 & 7 == 4)
        if p0 & 7 == 2 and p2 == 41 and vex_pp == 2 and opcode in (48, 49, 50, 51, 52, 53):
            reg, rm = modrm()
            regfield = reg
            reg = reg + (16 if not p0 >> 4 & 1 else 0)
            if rm[0] == "r":
                rm = ("r", rm[1] + (16 if p0 >> 3 & 1 else 0))
            elif rm[0] == "m":
                _, base, index, scale, disp, rip = rm
                if rip:
                    raise EvidenceError("rip-relative APX form at %#x" % va)
                if base is not None:
                    base = base + (16 if p0 >> 3 & 1 else 0)
                if index is not None:
                    index = index + (16 if not p1 >> 2 & 1 else 0)
                elif sib_index4 and not p1 >> 2 & 1:
                    index = 20
                membase = 0 if base is None else base + 1
                memidx = 0 if index is None else index + 1
                memscale = {1: 0, 2: 1, 4: 2, 8: 3}[scale]
                memdisp = disp
            if rm[0] != "m":
                raise EvidenceError("EVEX EGPR-addressing form needs memory operand at %#x" % va)
            dest = reg
            src1 = (~vvvv) & 15
            imm_val = vex_pp
            cc_val = vex_w
            width = 8
            return finish("vevexegpraddrmaskpmovtruncstore256", ("r", dest), ("x", 0), width, target=(opcode | dest << 8 | src1 << 13 | src2 << 18 | regfield << 23 | (imm_val & 0xFFFFFFFF) << 28 | membase << 60 | memidx << 66 | memscale << 72 | (memdisp & 0xFFFFFFFF) << 74 | cc_val << 106 | dfv << 110))
        raise EvidenceError("undecodable EVEX GPR opcode %#x at %#x" % (opcode, va))
    if 0x50 <= byte <= 0x57:
        return finish("push", ("r", (byte & 7) | ((rex & 1) << 3)), w=stack)
    if 0x58 <= byte <= 0x5F:
        return finish("pop", ("r", (byte & 7) | ((rex & 1) << 3)), w=stack)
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
    if byte == 0x90 and not rex & 1:
        return finish("nop")
    if 0x90 <= byte <= 0x97:
        return finish("xchg", ("r", (byte & 7) | ((rex & 1) << 3)), ("r", RAX), width)
    if byte == 0x6A:
        value = immediate(1)
        return finish("pushi", ("i", value), w=stack)
    if byte == 0x68:
        value = immediate(2 if stack == 2 else 4)
        return finish("pushi", ("i", value), w=stack)
    if byte == 0xC2:
        return finish("ret", target=immediate(2) & 0xFFFF)
    if byte == 0xC9:
        return finish("leave")
    if byte == 0xC8:
        alloc = immediate(2) & 0xFFFF
        level = window[pos] & 31
        pos += 1
        return finish("enter", ("i", alloc), ("i", level), w=8)
    if 0xE0 <= byte <= 0xE3:
        rel = immediate(1)
        return finish({0xE0: "loopne", 0xE1: "loope", 0xE2: "loop", 0xE3: "jrcxz"}[byte],
                      target=va + pos + rel)
    if byte == 0x8F:
        reg, rm = modrm()
        if reg & 7:
            raise EvidenceError("unsupported group 1a opcode at %#x" % va)
        return finish("popm", rm, w=stack)
    if byte in (0x9C, 0x9D):
        # PUSHF/POPF: 64-bit by default in long mode, 16-bit with 66;
        # there is no 32-bit form and REX.W is redundant.
        return finish("pushf" if byte == 0x9C else "popf", w=2 if opsize else 8)
    if byte in (0x9E, 0x9F):
        # SAHF/LAHF always move AH, with or without REX or 66.
        return finish("sahf" if byte == 0x9E else "lahf", w=1)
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
            return finish("pushm", rm, w=stack)
        raise EvidenceError("unsupported group 5 opcode at %#x" % va)
    if byte in (0x86, 0x87):
        reg, rm = modrm()
        return finish("xchg", rm, ("r", reg), 1 if byte == 0x86 else width)
    if byte in (0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF):
        name = {0xA4: "movs", 0xA5: "movs", 0xA6: "cmps", 0xA7: "cmps",
                0xAA: "stos", 0xAB: "stos", 0xAC: "lods", 0xAD: "lods",
                0xAE: "scas", 0xAF: "scas"}[byte]
        if repne and name not in ("cmps", "scas"):
            raise EvidenceError("repne string opcode at %#x" % va)
        # target carries the repeat mode: 0 none, 1 rep/repe, 2 repne.
        repeat = 2 if repne else 1 if rep else 0
        return finish(name, w=1 if not byte & 1 else width, target=repeat)
    if byte in (0xA0, 0xA1, 0xA2, 0xA3):
        # moffs64: the address is a full 64-bit immediate (no 0x67
        # address-size prefix is decoded anywhere in this module).
        mem = ("m", None, None, 1, immediate(8) & MASK[8], False)
        w = 1 if byte in (0xA0, 0xA2) else width
        if byte in (0xA0, 0xA1):
            return finish("mov", ("r", RAX), mem, w)
        return finish("mov", mem, ("r", RAX), w)
    if byte == 0xD7:
        return finish("xlat", w=1)
    if byte in (0xF5, 0xF8, 0xF9, 0xFC, 0xFD):
        return finish({0xF5: "cmc", 0xF8: "clc", 0xF9: "stc",
                       0xFC: "cld", 0xFD: "std"}[byte], w=1)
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
        if two == 0xC6 and not opsize and not repne and not rep:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufps", ("x", reg), rm, 16, target=value)
        if two == 0xC4 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 7
            if rm[0] == "x":
                rm = ("r", rm[1])
            return finish("pinsrw", ("x", reg), rm, 16, target=value)
        if two == 0xC5 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 7
            if rm[0] != "x":
                raise EvidenceError("pextrw memory operand at %#x" % va)
            return finish("pextrw", ("r", reg), rm, 4, target=value)
        if two == 0xC2 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("cmppd", ("x", reg), rm, 16, target=value)
        if two == 0x50 and opsize:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("movmskpd memory operand at %#x" % va)
            return finish("movmskpd", ("r", reg), rm, 4)
        if two == 0x50 and not opsize and not rep and not repne:
            reg, rm = modrm(True)
            if rm[0] != "x":
                raise EvidenceError("movmskps memory operand at %#x" % va)
            return finish("movmskps", ("r", reg), rm, 4)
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
            if reg & 7 not in (2, 4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({2: "psrld", 4: "psrad", 6: "pslld"}[reg & 7], rm, ("i", value), 16)
        if two == 0x73 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (2, 3, 6, 7):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            if rm[0] != "x":
                raise EvidenceError("vector shift memory operand at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({2: "psrlq", 3: "psrldq", 6: "psllq", 7: "pslldq"}[reg & 7], rm, ("i", value), 16)
        if two in (0xA3, 0xAB, 0xB3, 0xBB):
            reg, rm = modrm()
            return finish({0xA3: "bt", 0xAB: "btsr", 0xB3: "btr", 0xBB: "btc"}[two], rm, ("r", reg), width)
        if two in (0xBE, 0xBF):
            reg, rm = modrm()
            if two == 0xBE and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                raise EvidenceError("high byte register at %#x" % va)
            return finish("movsx", ("r", reg), rm, width, cc=1 if two == 0xBE else 2)
        if two == 0xBA:
            reg, rm = modrm()
            if reg & 7 not in (4, 5, 6, 7):
                raise EvidenceError("unsupported bit test at %#x" % va)
            value = immediate(1) & 0xFF
            return finish({4: "bt", 5: "btsr", 6: "btr", 7: "btc"}[reg & 7], rm, ("i", value), width)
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
        if two == 0x38:
            three = window[pos]
            pos += 1
            if three in (0xF0, 0xF1) and not rep:
                reg, rm = modrm()
                if repne:
                    # CRC32 (F2 0F38 F0/F1): the destination is always
                    # r32, or r64 with REX.W; cc carries the source width
                    # (F0 byte, F1 16/32/64 by 66/REX.W).
                    if three == 0xF0 and opsize:
                        raise EvidenceError("crc32 byte form with 66 at %#x" % va)
                    if three == 0xF0 and not rex and rm[0] == "r" and 4 <= rm[1] <= 7:
                        rm = ("h", rm[1] - 4)
                    return finish("crc32", ("r", reg), rm,
                                  8 if wide else 4,
                                  cc=1 if three == 0xF0 else width)
                # MOVBE (0F38 F0 load, F1 store) is memory-only.
                if rm[0] != "m":
                    raise EvidenceError("movbe register operand at %#x" % va)
                if three == 0xF0:
                    return finish("movbe", ("r", reg), rm, width)
                return finish("movbe", rm, ("r", reg), width)
            raise EvidenceError("undecodable 0f38 opcode %#x at %#x" % (three, va))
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
                  (0x54, True): "andpd", (0xDF, True): "pandn", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x60, True): "punpcklbw",
                  (0x74, True): "pcmpeqb", (0x75, True): "pcmpeqw", (0x76, True): "pcmpeqd",
                  (0x64, True): "pcmpgtb", (0x65, True): "pcmpgtw", (0x14, False): "punpckldq", (0x6C, True): "punpcklqdq",
                  (0xDB, True): "andpd", (0xEB, True): "orpd", (0x58, True): "addpd", (0x5E, True): "divpd",
                  (0x14, True): "punpcklqdq", (0x59, True): "mulpd", (0x5F, True): "maxpd", (0x55, True): "andnpd",
                  (0x67, True): "packuswb", (0x63, True): "packsswb", (0x6B, True): "packssdw", (0x61, True): "punpcklwd",
                  (0x68, True): "punpckhbw", (0x69, True): "punpckhwd", (0x6A, True): "punpckhdq",
                  (0x6D, True): "punpckhqdq", (0x66, True): "pcmpgtd",
                  (0xFC, True): "paddb", (0xFD, True): "paddw", (0xFE, True): "paddd", (0xD4, True): "paddq"}
        if (two, opsize) in vector:
            reg, rm = modrm(True)
            return finish(vector[(two, opsize)], ("x", reg), rm, 16)
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and repne:
            reg, rm = modrm(True)
            return finish({0x58: "addsd", 0x59: "mulsd", 0x5C: "subsd", 0x5D: "minsd", 0x5E: "divsd", 0x5F: "maxsd"}[two], ("x", reg), rm, 8)
        if two == 0xC2 and repne:
            reg, rm = modrm(True)
            if immediate(1) != 0:
                raise EvidenceError("unsupported compare predicate at %#x" % va)
            return finish("cmpeqsd", ("x", reg), rm, 8)
        if two == 0x2C and repne:
            reg, rm = modrm(True)
            return finish("cvttsd2si", ("r", reg), rm, 8)
        if two == 0x2A and repne:
            reg, rm = modrm()
            return finish("cvtsi2sd", ("x", reg), rm, 8)
        if two == 0x2A and rep and not (opsize or repne):
            reg, rm = modrm()
            return finish("cvtsi2ss", ("x", reg), rm, 8)
        if two == 0x2E and opsize:
            reg, rm = modrm(True)
            return finish("ucomisd", ("x", reg), rm, 8)
        if two == 0x6E and opsize and not wide:
            reg, rm = modrm()
            return finish("movd", ("x", reg), rm, 4)
        if two == 0xC4 and opsize:
            reg, rm = modrm()  # pinsrw xmm, r32/m16, imm8: rm is a general register or memory
            value = immediate(1) & 0xFF
            return finish("pinsrw", ("x", reg), rm, 2, target=value)
        if two == 0x70 and (opsize or rep or repne):
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("pshufd" if opsize else "pshufhw" if rep else "pshuflw", ("x", reg), rm, 16, target=value)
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
        if two == 0x16 and not rep and not repne:
            reg, rm = modrm(True)
            if opsize:
                # 66 0F 16 MOVHPD xmm, m64 is memory-only (the plain
                # register form is MOVLHPS); the low qword is kept,
                # exactly as in the MOVHPS load step.
                if rm[0] == "x":
                    raise EvidenceError("movhpd register operand at %#x" % va)
                return finish("movhps", ("x", reg), rm, 8)
            return finish("movlhps" if rm[0] == "x" else "movhps", ("x", reg), rm, 8)
        if two == 0x12 and not rep and not repne:
            reg, rm = modrm(True)
            if opsize:
                # 66 0F 12 MOVLPD xmm, m64 is memory-only (the plain
                # register form is MOVHLPS); the high qword is kept,
                # exactly as in the MOVLPS load step.
                if rm[0] == "x":
                    raise EvidenceError("movlpd register operand at %#x" % va)
                return finish("movlps", ("x", reg), rm, 8)
            return finish("movhlps" if rm[0] == "x" else "movlps", ("x", reg), rm, 8)
        if two == 0x17 and not rep and not repne:
            # 0F 17 MOVHPS / 66 0F 17 MOVHPD m64, xmm store the high
            # qword; both are memory-only, like the 0F 13 low store.
            reg, rm = modrm(True)
            if rm[0] == "x":
                raise EvidenceError("movhps register operand at %#x" % va)
            return finish("movhpsout", rm, ("x", reg), 8)
        if two == 0x7E and opsize and not wide:
            reg, rm = modrm()
            return finish("movdout", rm, ("x", reg), 4)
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
        if two in (0xB1, 0xB0):
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), 1 if two == 0xB0 else width)
        if two == 0xAD:
            reg, rm = modrm()
            return finish("shrd", rm, ("r", reg), width)
        if two == 0xA5:
            reg, rm = modrm()
            return finish("shld", rm, ("r", reg), width)
        if two == 0xC3 and not (opsize or rep or repne):
            # MOVNTI m32/m64, r32/r64: a non-temporal store hint only;
            # the stored value and flags are exactly MOV's.  There is
            # no 16-bit or register-destination form.
            reg, rm = modrm()
            if rm[0] != "m":
                raise EvidenceError("movnti register operand at %#x" % va)
            return finish("movnti", rm, ("r", reg), width)
        if two in (0xB6, 0xB7):
            reg, rm = modrm()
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
        self.overlay = None

    def reset(self, used=HEAP_SIZE):
        """Refill the stack and the first `used` heap bytes; the rest must still be untouched."""
        self.stack[:] = self.fresh[0]
        self.heap[:used] = memoryview(self.fresh[1])[:used]

    def locate(self, addr, count):
        if self.stack_base <= addr and addr + count <= STACK_TOP:
            return self.stack, addr - self.stack_base
        if HEAP_BASE <= addr and addr + count <= HEAP_BASE + HEAP_SIZE:
            return self.heap, addr - HEAP_BASE
        if self.overlay is not None and OVERLAY_LOW <= addr and addr + count <= OVERLAY_LOW + 0x60:
            return self.overlay, addr - OVERLAY_LOW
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
        self.cf = self.zf = self.sf = self.of = self.pf = self.af = False
        self.df = False
        # A decoded instruction is not a claim that every ISA side effect is
        # modeled. Refuse consumers of flags this model does not supply.
        self.unsupported_flags = set()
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
        needed = ({"of"}, {"cf"}, {"zf"}, {"cf", "zf"}, {"sf"},
                  {"pf"}, {"sf", "of"}, {"zf", "sf", "of"})[code >> 1]
        self.require_flags(needed)
        result = {
            0: self.of, 1: self.cf, 2: self.zf, 3: self.cf or self.zf, 4: self.sf,
            5: self.pf, 6: self.sf != self.of, 7: self.zf or self.sf != self.of,
        }[code >> 1]
        return bool(result) != bool(code & 1)

    def require_flags(self, flags):
        missing = self.unsupported_flags.intersection(flags)
        if missing:
            raise Halt("unmodeled or undefined flag read: " + ", ".join(sorted(missing)))

    def encoding_rex(self, row):
        raw = self.read_code(row.va, row.size)
        pos = 0
        while pos < len(raw) and raw[pos] in (0x66, 0xF2, 0xF3, 0xF0, 0x2E):
            pos += 1
        return raw[pos] if pos < len(raw) and 0x40 <= raw[pos] <= 0x4F else 0

    def set_logic(self, result, width):
        self.cf = self.of = False
        self.zf = result & MASK[width] == 0
        self.unsupported_flags.difference_update(("cf", "of", "zf", "sf", "pf"))
        # Auxiliary carry is defined by x86 but not implemented
        # here; consumers (LAHF, PUSHF) refuse it.
        self.unsupported_flags.update(("af",))
        self.pf = bin(result & 0xFF).count("1") % 2 == 0  # PF: even parity of low byte
        self.sf = bool(result & SIGN[width])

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
        self.unsupported_flags.difference_update(("cf", "of", "zf", "sf", "pf"))
        self.unsupported_flags.update(("af",))
        self.pf = bin(result & 0xFF).count("1") % 2 == 0  # PF: even parity of low byte
        self.zf = result == 0
        self.sf = bool(result & SIGN[width])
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
        self.unsupported_flags.update(("cf", "of", "zf", "sf", "pf", "af"))

    def run(self, entry, args, stack=()):
        self.df = False  # the ABI requires DF clear at entry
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
        width = row.width
        if op in ("mov", "movnti"):
            self.put(row.a, width, self.get(row.b, width))
        elif op == "jcc":
            return row.target if self.condition(row.cc) else row.next
        elif op in ("loop", "loope", "loopne", "jrcxz"):
            if op in ("loope", "loopne"):
                self.require_flags(("zf",))
            if op != "jrcxz":
                self.regs[RCX] = (self.regs[RCX] - 1) & MASK[8]
            taken = self.regs[RCX] == 0 if op == "jrcxz" else self.regs[RCX] != 0
            if op == "loope":
                taken = taken and self.zf
            elif op == "loopne":
                taken = taken and not self.zf
            return row.target if taken else row.next
        elif op == "lea":
            self.put(row.a, width, self.address(row.b))
        elif op == "push":
            # PUSH RSP pushes the pre-decrement value; the argument is
            # read before push() moves RSP.
            self.push(self.regs[row.a[1]], width)
        elif op == "pop":
            # POP SP/RSP: the popped value wins over the increment,
            # and a 16-bit pop preserves the upper bits of RSP.
            self.put(row.a, width, self.pop(width))
        elif op in ("add", "adc", "sub", "sbb", "cmp"):
            if op in ("adc", "sbb"):
                self.require_flags(("cf",))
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
            # The source (which may address through RSP) is read
            # before RSP is decremented.
            self.push(self.get(row.a, width), width)
        elif op == "pushi":
            # The immediate was sign-extended at decode; the write
            # masks it to the stack width.
            self.push(row.a[1], width)
        elif op == "leave":
            self.regs[RSP] = self.regs[RBP]
            self.regs[RBP] = self.pop()
        elif op == "popm":
            # The destination address is computed after RSP is incremented,
            # so pop [rsp] writes above the popped slot, not into it.
            value = self.pop(width)
            self.put(row.a, width, value)
        elif op == "enter":
            if row.b[1]:
                raise Halt("unmodeled ENTER nesting level %d at %#x" % (row.b[1], row.va))
            self.push(self.regs[RBP])
            self.regs[RBP] = self.regs[RSP]
            self.regs[RSP] = (self.regs[RSP] - row.a[1]) & MASK[8]
        elif op in ("bt", "btsr", "btr", "btc"):
            if row.b[0] == "r" and row.a[0] == "m" and self.get(row.b, width) >= 8 * width:
                raise Halt("unmodeled memory bit-string offset")
            index = row.b[1] if row.b[0] == "i" else self.get(row.b, width)
            bit = index & (8 * width - 1)
            value = self.get(row.a, width)
            self.cf = bool(value >> bit & 1)
            self.unsupported_flags.discard("cf")
            self.unsupported_flags.update(("of", "sf", "pf", "af"))
            if op == "btsr":
                self.put(row.a, width, value | 1 << bit)
            elif op == "btr":
                self.put(row.a, width, value & ~(1 << bit))
            elif op == "btc":
                self.put(row.a, width, value ^ 1 << bit)
        elif op == "movsx":
            if row.cc == 1 and row.b[0] == "r" and 4 <= row.b[1] <= 7 and not self.encoding_rex(row):
                raise Halt("unmodeled high-byte sign-extension source")
            value = self.get(row.b, row.cc)
            self.put(row.a, width, value - (1 << (8 * row.cc)) if value & SIGN[row.cc] else value)
        elif op in ("rol", "ror", "rcl", "rcr"):
            bits = 8 * width
            count = self.get(row.b, 1) & (63 if width == 8 else 31)
            value = self.get(row.a, width)
            if op in ("rcl", "rcr"):
                if count:
                    self.require_flags(("cf",))
                # Rotate the operand and CF as one bits+1 ring; the count
                # is reduced modulo bits+1 (9/17 for byte/word forms).
                rotate = count % (bits + 1)
                ring = value | int(self.cf) << bits
                if rotate:
                    if op == "rcl":
                        ring = (ring << rotate | ring >> (bits + 1 - rotate)) & ((1 << (bits + 1)) - 1)
                    else:
                        ring = (ring >> rotate | ring << (bits + 1 - rotate)) & ((1 << (bits + 1)) - 1)
                result = ring & MASK[width]
                self.put(row.a, width, result)
                if count:
                    self.cf = bool(ring >> bits & 1)
                    self.unsupported_flags.discard("cf")
                    if count == 1:
                        if op == "rcl":
                            self.of = bool(result & SIGN[width]) != self.cf
                        else:
                            self.of = bool(result & SIGN[width]) != bool(result >> (bits - 2) & 1)
                        self.unsupported_flags.discard("of")
                    else:
                        # OF is undefined for counts above 1.
                        self.unsupported_flags.add("of")
                return row.next
            rotate = count % bits
            if op == "rol":
                result = (value << rotate | value >> (bits - rotate)) & MASK[width] if rotate else value
            else:
                result = (value >> rotate | value << (bits - rotate)) & MASK[width] if rotate else value
            self.put(row.a, width, result)
            if count:
                # CF is the last bit rotated; OF is defined for count 1.
                # SF/ZF/PF are not affected by rotates.
                self.cf = bool(result & 1) if op == "rol" else bool(result & SIGN[width])
                self.unsupported_flags.discard("cf")
                if count == 1:
                    if op == "rol":
                        self.of = bool(result & SIGN[width]) != self.cf
                    else:
                        self.of = bool(result & SIGN[width]) != bool(result >> (bits - 2) & 1)
                    self.unsupported_flags.discard("of")
                else:
                    # OF is undefined for counts above 1.
                    self.unsupported_flags.add("of")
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
            target = self.pop()
            if row.target:
                self.regs[RSP] += row.target
            return target
        elif op == "movzx":
            if row.cc == 1 and row.b[0] == "r" and 4 <= row.b[1] <= 7 and not self.encoding_rex(row):
                raise Halt("unmodeled high-byte zero-extension source")
            self.put(row.a, width, self.get(row.b, row.cc))
        elif op == "set":
            self.put(row.a, 1, int(self.condition(row.cc)))
        elif op == "cmov":
            value = self.get(row.b, width)
            self.put(row.a, width, value if self.condition(row.cc) else self.get(row.a, width))
        elif op in ("inc", "dec"):
            carry = self.cf
            carry_unsupported = "cf" in self.unsupported_flags
            value = self.add_sub(self.get(row.a, width), 1, 0, width, op == "dec")
            self.cf = carry
            if carry_unsupported:
                self.unsupported_flags.add("cf")
            self.put(row.a, width, value)
        elif op == "neg":
            value = self.add_sub(0, self.get(row.a, width), 0, width, True)
            self.put(row.a, width, value)
        elif op == "not":
            self.put(row.a, width, ~self.get(row.a, width))
        elif op == "imul1":
            if width != 8:
                raise Halt("unmodeled one-operand signed multiply width")
            left, right = self.regs[RAX], self.get(row.a, 8)
            left -= (left >> 63) << 64
            right -= (right >> 63) << 64
            product = left * right
            self.regs[RAX] = product & MASK[8]
            self.regs[RDX] = (product >> 64) & MASK[8]
            self.cf = self.of = not -(1 << 63) <= product < 1 << 63
            self.unsupported_flags.difference_update(("cf", "of"))
            self.unsupported_flags.update(("zf", "sf", "pf", "af"))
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
            self.unsupported_flags.difference_update(("cf", "of"))
            self.unsupported_flags.update(("zf", "sf", "pf", "af"))
        elif op == "imul3":
            bits = 8 * width
            left, right = self.get(row.b, width), row.target & MASK[width]
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.unsupported_flags.difference_update(("cf", "of"))
            self.unsupported_flags.update(("zf", "sf", "pf", "af"))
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
                self.unsupported_flags.update(("cf", "of"))
                if op == "sar" and count == 1:
                    self.unsupported_flags.discard("of")  # the defined value is already zero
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
            self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | (((self.regs[RAX] & 0xFF) ^ 0x80) - 0x80 & MASK[2])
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
            self.unsupported_flags.difference_update(("cf", "of"))
            self.unsupported_flags.update(("zf", "sf", "pf", "af"))
            self.put(row.a, width, product)
        elif op in ("clc", "stc", "cmc"):
            if op == "cmc":
                self.require_flags(("cf",))
                self.cf = not self.cf
            else:
                self.cf = op == "stc"
                self.unsupported_flags.discard("cf")
        elif op in ("cld", "std"):
            self.df = op == "std"
        elif op == "lahf":
            # AH = SF:ZF:0:AF:0:PF:1:CF. Integer PF/AF are unmodeled
            # here, so this refuses after ALU ops exactly as JP does;
            # it succeeds only when every bit it copies is supplied
            # (SAHF, POPF, POPCNT, UCOMISD, entry state).
            self.require_flags(("sf", "zf", "af", "pf", "cf"))
            ah = (int(self.sf) << 7 | int(self.zf) << 6 | int(self.af) << 4
                  | int(self.pf) << 2 | 1 << 1 | int(self.cf))
            self.regs[RAX] = (self.regs[RAX] & ~0xFF00) | ah << 8
        elif op == "sahf":
            # SF/ZF/AF/PF/CF load from AH; OF is not affected. The
            # loaded PF/AF are concrete, so later LAHF/JP may use them.
            ah = self.regs[RAX] >> 8 & 0xFF
            self.sf = bool(ah & 0x80)
            self.zf = bool(ah & 0x40)
            self.af = bool(ah & 0x10)
            self.pf = bool(ah & 0x04)
            self.cf = bool(ah & 0x01)
            self.unsupported_flags.difference_update(("sf", "zf", "af", "pf", "cf"))
        elif op == "pushf":
            # Status bits plus the reserved 1 and IF, the ordinary
            # CPL3 image (IOPL/NT/AC/ID are not modeled and read 0).
            # Refuses when a status bit it would copy is unmodeled.
            self.require_flags(("cf", "pf", "af", "zf", "sf", "of"))
            value = (int(self.cf) | 1 << 1 | int(self.pf) << 2 | int(self.af) << 4
                     | int(self.zf) << 6 | int(self.sf) << 7 | 1 << 9
                     | int(self.df) << 10 | int(self.of) << 11)
            if width == 2:
                self.regs[RSP] -= 2
                self.memory.write(self.regs[RSP], 2, value)
            else:
                self.push(value)
        elif op == "popf":
            value = self.memory.read(self.regs[RSP], width)
            if value & 0x100:
                # TF would single-step the next instruction; that trap
                # is not modeled, so refuse instead of dropping it.
                raise Halt("unmodeled POPF trap flag at %#x" % row.va)
            self.regs[RSP] += width
            # Only the modeled status flags and DF load. IF/IOPL/NT/VM
            # cannot load at CPL3; AC/ID/RF are not modeled.
            self.cf = bool(value & 0x001)
            self.pf = bool(value & 0x004)
            self.af = bool(value & 0x010)
            self.zf = bool(value & 0x040)
            self.sf = bool(value & 0x080)
            self.df = bool(value & 0x400)
            self.of = bool(value & 0x800)
            self.unsupported_flags.difference_update(
                ("cf", "pf", "af", "zf", "sf", "of"))
        elif op == "xlat":
            addr = (self.regs[RBX] + (self.regs[RAX] & 0xFF)) & MASK[8]
            self.regs[RAX] = (self.regs[RAX] & ~0xFF) | self.memory.read(addr, 1)
        elif op in ("movs", "cmps", "stos", "lods", "scas"):
            # One element per iteration; DF picks the direction and a
            # repeat prefix re-checks RCX (and ZF for cmps/scas) between
            # elements, exactly as the hardware loop does. RCX == 0 up
            # front touches neither memory nor flags.
            step = -width if self.df else width
            done = 0
            while True:
                if row.target:
                    if self.regs[RCX] == 0:
                        break
                    self.regs[RCX] = (self.regs[RCX] - 1) & MASK[8]
                if op == "movs":
                    self.memory.write(self.regs[RDI], width,
                                      self.memory.read(self.regs[RSI], width))
                    self.regs[RSI] = (self.regs[RSI] + step) & MASK[8]
                    self.regs[RDI] = (self.regs[RDI] + step) & MASK[8]
                elif op == "cmps":
                    self.add_sub(self.memory.read(self.regs[RSI], width),
                                 self.memory.read(self.regs[RDI], width),
                                 0, width, True)
                    self.regs[RSI] = (self.regs[RSI] + step) & MASK[8]
                    self.regs[RDI] = (self.regs[RDI] + step) & MASK[8]
                elif op == "stos":
                    self.memory.write(self.regs[RDI], width,
                                      self.regs[RAX] & MASK[width])
                    self.regs[RDI] = (self.regs[RDI] + step) & MASK[8]
                elif op == "lods":
                    self.put(("r", RAX), width,
                             self.memory.read(self.regs[RSI], width))
                    self.regs[RSI] = (self.regs[RSI] + step) & MASK[8]
                else:  # scas
                    self.add_sub(self.regs[RAX] & MASK[width],
                                 self.memory.read(self.regs[RDI], width),
                                 0, width, True)
                    self.regs[RDI] = (self.regs[RDI] + step) & MASK[8]
                done += 1
                if done > STEP_LIMIT:
                    raise Halt("step limit")
                if not row.target:
                    break
                if op in ("cmps", "scas"):
                    if row.target == 1 and not self.zf:
                        break
                    if row.target == 2 and self.zf:
                        break
        elif op in ("nop", "lfence", "mfence", "sfence",
                    "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2"):
            pass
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
        elif op == "movbe":
            self.put(row.a, width,
                     int.from_bytes(self.get(row.b, width).to_bytes(width, "little"), "big"))
        elif op == "bswap":
            self.put(row.a, width, int.from_bytes(self.get(row.a, width).to_bytes(width, "little"), "big"))
        elif op in ("bsr", "bsf"):
            source = self.get(row.b, width)
            self.zf = source == 0
            self.unsupported_flags.discard("zf")
            self.unsupported_flags.update(("cf", "of", "sf", "pf", "af"))
            if source == 0:
                raise Halt("%s of zero at %#x" % (op, row.va))
            index = source.bit_length() - 1 if op == "bsr" else (source & -source).bit_length() - 1
            self.put(row.a, width, index)
        elif op == "popcnt":
            source = self.get(row.b, width)
            self.cf = self.of = self.sf = self.pf = self.af = False
            self.zf = source == 0
            self.unsupported_flags.difference_update(("cf", "of", "zf", "sf", "pf", "af"))
            self.put(row.a, width, bin(source).count("1"))
        elif op == "lzcnt":
            source = self.get(row.b, width)
            bits = 8 * width
            count = bits - source.bit_length() if source else bits
            self.cf = source == 0
            self.zf = count == 0
            self.unsupported_flags.difference_update(("cf", "zf"))
            self.unsupported_flags.update(("of", "sf", "pf", "af"))
            self.put(row.a, width, count)
        elif op in ("shld", "shrd"):
            if width not in (2, 4, 8):
                raise Halt("unmodeled double-shift width")
            bits = 8 * width
            count = (row.target if row.target is not None else self.regs[RCX]) & (63 if width == 8 else 31)
            high, low = self.get(row.a, width), self.get(row.b, width)
            if count:
                if op == "shld":
                    if count <= bits:
                        value = ((high << count) | (low >> (bits - count))) & MASK[width]
                        self.cf = bool((high >> (bits - count)) & 1)
                    else:
                        shift = count - bits
                        value = ((low << shift) | (high >> (bits - shift))) & MASK[width]
                        self.cf = bool((low >> (bits - shift)) & 1)
                else:
                    if count <= bits:
                        value = ((high >> count) | (low << (bits - count))) & MASK[width]
                        self.cf = bool((high >> (count - 1)) & 1)
                    else:
                        shift = count - bits
                        value = ((low >> shift) | (high << (bits - shift))) & MASK[width]
                        self.cf = bool((low >> (shift - 1)) & 1)
                self.put(row.a, width, value)
                self.zf = value == 0
                self.sf = bool(value & SIGN[width])
                self.pf = bin(value & 0xFF).count("1") % 2 == 0
                self.unsupported_flags.difference_update(("cf", "sf", "zf", "pf"))
                self.unsupported_flags.add("af")
                if count == 1:
                    self.of = bool(high & SIGN[width]) != bool(value & SIGN[width])
                    self.unsupported_flags.discard("of")
                else:
                    self.unsupported_flags.add("of")
            elif width == 4 and row.a[0] == "r":
                self.put(row.a, 4, high)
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
            self.unsupported_flags.update(("cf", "of", "sf", "zf", "pf", "af"))
        elif op == "idiv":
            bits = 8 * width
            raw_divisor = self.get(row.a, width)
            divisor = raw_divisor - (1 << bits) if raw_divisor & SIGN[width] else raw_divisor
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            if width == 1:
                # Byte idiv is AL = AX / src, AH = AX % src; RDX untouched.
                dividend = self.regs[RAX] & MASK[2]
                dividend -= (1 << 16) if dividend & SIGN[2] else 0
            else:
                dividend = (self.regs[RDX] & MASK[width]) << bits | (self.regs[RAX] & MASK[width])
                dividend -= (1 << (2 * bits)) if dividend >> (2 * bits - 1) & 1 else 0
            quotient = abs(dividend) // abs(divisor)
            if (dividend < 0) != (divisor < 0):
                quotient = -quotient
            remainder = dividend - quotient * divisor
            if not -SIGN[width] <= quotient < SIGN[width]:
                raise Halt("division overflow at %#x" % row.va)
            if width == 1:
                self.regs[RAX] = (self.regs[RAX] & ~MASK[2]) | (remainder & MASK[1]) << 8 | quotient & MASK[1]
            else:
                self.put(("r", RAX), width, quotient)
                self.put(("r", RDX), width, remainder)
            self.unsupported_flags.update(("cf", "of", "sf", "zf", "pf", "af"))
        elif op == "movsxd":
            # Source is a dword at 64-bit width, else the operand width
            # itself (word/dword); a 32-bit destination zero-extends via
            # put, a 16-bit one preserves the upper bits.
            source = 4 if width == 8 else width
            value = self.get(row.b, source)
            self.put(row.a, width,
                     value - (1 << (8 * source)) if value & SIGN[source] else value)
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
            if row.a[0] == "x" and row.b[0] == "x":
                self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | (self.xmm[row.b[1]] & MASK[4])
            elif row.a[0] == "x":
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
                # F3 0F 7E source may be an XMM register; get() only
                # reads general registers, immediates and memory.
                self.xmm[row.a[1]] = (self.xmm[row.b[1]] & MASK[8]
                                       if row.b[0] == "x" else self.get(row.b, 8))
            else:
                self.put(row.a, 8, self.xmm[row.b[1]] & MASK[8])
        elif op in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd"):
            if op in ("addsd", "divsd", "subsd", "mulsd"):
                self.set_low(row.a[1], sse_arith(op[:3], self.low(row.a), self.low(row.b)))
                return
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            if op == "minsd":
                result = left if left < right else right
            else:
                result = left if left > right else right
            self.set_low(row.a[1], to_bits(result))
        elif op == "ucomisd":
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            unordered = left != left or right != right
            self.of = self.sf = self.af = False
            self.pf = unordered
            self.zf = unordered or left == right
            self.cf = unordered or left < right
            self.unsupported_flags.clear()
        elif op == "cvttsd2si":
            if not self.encoding_rex(row) & 8:
                raise Halt("unmodeled 32-bit float-to-integer conversion")
            value = to_float(self.low(row.b))
            if value != value or not -9223372036854775808.0 <= value < 9223372036854775808.0:
                self.put(row.a, 8, 1 << 63)
            else:
                self.put(row.a, 8, int(value))
        elif op == "cvtsi2sd":
            if not self.encoding_rex(row) & 8:
                raise Halt("unmodeled 32-bit integer-to-float conversion")
            value = self.get(row.b, 8)
            self.set_low(row.a[1], to_bits(float(value - (1 << 64) if value & SIGN[8] else value)))
        elif op == "cvtsi2ss":
            if not self.encoding_rex(row) & 8:
                raise Halt("unmodeled 32-bit integer-to-float conversion")
            value = self.get(row.b, 8)
            signed = value - (1 << 64) if value & SIGN[8] else value
            if abs(signed) >> 53:  # keep 53 bits and a sticky bit, so the value is rounded only once
                signed = (signed >> 11 | (signed & 0x7FF != 0)) << 11
            bits = struct.unpack("<I", struct.pack("<f", float(signed)))[0]
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~MASK[4]) | bits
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
        elif op == "pinsrw":
            shift = 16 * (row.target & 7)
            self.xmm[row.a[1]] = self.xmm[row.a[1]] & ~(0xFFFF << shift) | self.get(row.b, 2) << shift
        elif op == "pextrw":
            self.put(row.a, 4, (self.xmm[row.b[1]] >> (16 * (row.target & 7))) & 0xFFFF)
        elif op == "punpcklbw":
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            self.xmm[row.a[1]] = int.from_bytes(bytes(byte for pair in zip(left[:8], right[:8]) for byte in pair), "little")
        elif op == "pshuflw":
            source = self.vector(row.b)
            words = [(source >> (16 * index)) & 0xFFFF for index in range(4)]
            low = sum(words[(row.target >> (2 * index)) & 3] << (16 * index) for index in range(4))
            self.xmm[row.a[1]] = source >> 64 << 64 | low
        elif op == "pshufhw":
            source = self.vector(row.b)
            words = [(source >> (16 * (index + 4))) & 0xFFFF for index in range(4)]
            high = sum(words[(row.target >> (2 * index)) & 3] << (16 * index) for index in range(4))
            self.xmm[row.a[1]] = high << 64 | source & MASK[8]
        elif op == "pshufd":
            source = self.vector(row.b)
            words = [(source >> (32 * index)) & MASK[4] for index in range(4)]
            self.xmm[row.a[1]] = sum(words[(row.target >> (2 * index)) & 3] << (32 * index) for index in range(4))
        elif op in ("pcmpeqb", "pcmpeqw", "pcmpeqd"):
            size = {"pcmpeqb": 1, "pcmpeqw": 2, "pcmpeqd": 4}[op]
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            lanes = (b"\xff" * size if left[at:at + size] == right[at:at + size] else bytes(size) for at in range(0, 16, size))
            self.xmm[row.a[1]] = int.from_bytes(b"".join(lanes), "little")
        elif op in ("paddb", "paddw", "paddd", "paddq"):
            size = {"paddb": 1, "paddw": 2, "paddd": 4, "paddq": 8}[op]
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            self.xmm[row.a[1]] = sum(((((left >> shift) & MASK[size]) + ((right >> shift) & MASK[size])) & MASK[size]) << shift
                                     for shift in range(0, 128, 8 * size))
        elif op == "pmovmskb":
            data = self.xmm[row.b[1]].to_bytes(16, "little")
            self.put(row.a, 4, sum((byte >> 7) << index for index, byte in enumerate(data)))
        elif op == "tzcnt":
            source = self.get(row.b, row.width)
            count = (source & -source).bit_length() - 1 if source else row.width * 8
            self.cf = source == 0
            self.zf = count == 0
            self.unsupported_flags.difference_update(("cf", "zf"))
            self.unsupported_flags.update(("of", "sf", "pf", "af"))
            self.put(row.a, row.width, count)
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
        elif op == "movhpsout":
            self.put(row.a, 8, self.xmm[row.b[1]] >> 64)
        elif op == "punpcklqdq":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | (self.vector(row.b) & MASK[8]) << 64
        elif op == "psrld":
            value = self.xmm[row.a[1]]
            self.xmm[row.a[1]] = sum(((((value >> shift) & MASK[4]) >> row.b[1]) if row.b[1] < 32 else 0) << shift
                                     for shift in (0, 32, 64, 96))
        elif op in ("punpckhbw", "punpckhwd", "punpckhdq"):
            size = {"punpckhbw": 1, "punpckhwd": 2, "punpckhdq": 4}[op]
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            lanes = b"".join(left[at:at + size] + right[at:at + size] for at in range(8, 16, size))
            self.xmm[row.a[1]] = int.from_bytes(lanes, "little")
        elif op == "punpckhqdq":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] >> 64) | ((self.vector(row.b) >> 64) << 64)
        elif op in ("pcmpgtb", "pcmpgtw", "pcmpgtd"):
            size = {"pcmpgtb": 1, "pcmpgtw": 2, "pcmpgtd": 4}[op]
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            value = 0
            for shift in range(0, 128, 8 * size):
                one, two = (left >> shift) & MASK[size], (right >> shift) & MASK[size]
                one = one - (1 << (8 * size)) if one & SIGN[size] else one
                two = two - (1 << (8 * size)) if two & SIGN[size] else two
                if one > two:
                    value |= MASK[size] << shift
            self.xmm[row.a[1]] = value
        elif op == "pinsrw":
            source = self.get(row.b, 2) if row.b[0] != "r" else self.regs[row.b[1]] & 0xFFFF
            shift = 16 * row.target
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & ~(0xFFFF << shift) & ((1 << 128) - 1)) | source << shift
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
        elif op == "psllq":
            value = self.xmm[row.a[1]]
            self.xmm[row.a[1]] = (((value & MASK[8]) << row.b[1]) & MASK[8]
                                  | (((value >> 64) << row.b[1]) & MASK[8]) << 64) if row.b[1] < 64 else 0
        elif op == "psrldq":
            self.xmm[row.a[1]] = 0 if row.b[1] > 15 else self.xmm[row.a[1]] >> (8 * row.b[1])
        elif op in ("addpd", "divpd", "mulpd", "maxpd"):
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            lanes = []
            for shift in (0, 64):
                one, two = to_float((left >> shift) & MASK[8]), to_float((right >> shift) & MASK[8])
                if op == "maxpd":
                    lanes.append(to_bits(one if one > two else two))
                else:
                    lanes.append(sse_arith({"addpd": "add", "divpd": "div", "mulpd": "mul"}[op], to_bits(one), to_bits(two)))
            self.xmm[row.a[1]] = lanes[0] | lanes[1] << 64
        elif op == "shufps":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            pick = [(left >> (32 * ((row.target >> 0) & 3))) & MASK[4], (left >> (32 * ((row.target >> 2) & 3))) & MASK[4],
                    (right >> (32 * ((row.target >> 4) & 3))) & MASK[4], (right >> (32 * ((row.target >> 6) & 3))) & MASK[4]]
            self.xmm[row.a[1]] = pick[0] | pick[1] << 32 | pick[2] << 64 | pick[3] << 96
        elif op == "punpcklwd":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            self.xmm[row.a[1]] = sum((((left if index % 2 == 0 else right) >> (16 * (index // 2))) & 0xFFFF) << (16 * index)
                                     for index in range(8))
        elif op == "pslldq":
            self.xmm[row.a[1]] = 0 if row.b[1] > 15 else (self.xmm[row.a[1]] << (8 * row.b[1])) & ((1 << 128) - 1)
        elif op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum(((value >> (32 * index + 31)) & 1) << index for index in range(4)))
        elif op == "packuswb":
            words = [(value >> (16 * index)) & 0xFFFF for value in (self.xmm[row.a[1]], self.vector(row.b)) for index in range(8)]
            self.xmm[row.a[1]] = sum((0 if w & 0x8000 else min(w, 0xFF)) << (8 * index) for index, w in enumerate(words))
        elif op in ("packsswb", "packssdw"):
            size = 2 if op == "packsswb" else 4
            count = 16 // size
            lanes = []
            for value in (self.xmm[row.a[1]], self.vector(row.b)):
                for index in range(count):
                    lane = (value >> (8 * size * index)) & MASK[size]
                    lanes.append(lane - (1 << (8 * size)) if lane & SIGN[size] else lane)
            low, high = -(1 << (4 * size - 1)), (1 << (4 * size - 1)) - 1
            self.xmm[row.a[1]] = sum((max(low, min(high, lane)) & MASK[size // 2]) << (4 * size * index)
                                     for index, lane in enumerate(lanes))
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
        elif op == "shufpd":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            first = (left >> (64 * (row.target & 1))) & MASK[8]
            second = (right >> (64 * ((row.target >> 1) & 1))) & MASK[8]
            self.xmm[row.a[1]] = first | second << 64
        elif op == "cmppd":
            if row.target not in (2, 5):
                raise Halt("unmodelled compare predicate at %#x" % row.va)
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            value = 0
            for shift in (0, 64):
                one, two = to_float((left >> shift) & MASK[8]), to_float((right >> shift) & MASK[8])
                if (one <= two) if row.target == 2 else not one < two:
                    value |= MASK[8] << shift
            self.xmm[row.a[1]] = value
        elif op == "cmpeqsd":
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            self.set_low(row.a[1], MASK[8] if left == right else 0)
        elif op == "andnpd":
            self.xmm[row.a[1]] = (~self.xmm[row.a[1]] & ((1 << 128) - 1)) & self.vector(row.b)
        elif op == "movmskpd":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, int(bool(value >> 63 & 1)) | int(bool(value >> 127 & 1)) << 1)
        elif op == "vevexegpraddrmaskpmovtruncstore256":
            src2 = src_read(self, row.b, 16)
            if len(self.regs) < 32:
                self.regs = list(self.regs) + [0] * (32 - len(self.regs))
            opcode = row.target & 0xFF
            dest = row.target >> 8 & 31
            src1 = row.target >> 13 & 31
            src2 = row.target >> 18 & 31
            regfield = row.target >> 23 & 31
            imm_val = row.target >> 28 & 0xFFFFFFFF
            if imm_val >> 31:
                imm_val -= 1 << 32
            cc_val = row.target >> 106 & 15
            dfv = row.target >> 110 & 15
            width = row.width
            mask = MASK[width]
            def mem_addr():
                addr = row.target >> 74 & 0xFFFFFFFF
                if addr >> 31:
                    addr -= 1 << 32
                base = row.target >> 60 & 63
                index = row.target >> 66 & 63
                if base:
                    addr += self.regs[base - 1]
                if index:
                    addr += self.regs[index - 1] << (row.target >> 72 & 3)
                return addr & MASK[8]
            def get_reg(reg):
                return self.regs[reg] & mask
            def put_reg(reg, value):
                if width >= 4:
                    self.regs[reg] = value & mask
                else:
                    self.regs[reg] = (self.regs[reg] & ~mask) | (value & mask)
            def alu_result(group, left, right):
                if group in (0, 2):
                    return self.add_sub(left, right,
                                        1 if group == 2 and self.cf else 0,
                                        width, False)
                if group in (3, 5, 7):
                    return self.add_sub(left, right,
                                        1 if group == 3 and self.cf else 0,
                                        width, True)
                result = {1: left | right, 4: left & right,
                          6: left ^ right}[group] & mask
                self.set_logic(result, width)
                return result
            def shift_result(op, value, count):
                count &= 63 if width == 8 else 31
                if count == 0:
                    return value & mask
                bits = 8 * width
                if op in (0, 1):  # rol / ror
                    c = count % bits
                    if op == 0:
                        result = ((value << c) | (value >> (bits - c))) & mask if c else value & mask
                        self.cf = bool(result & 1)
                    else:
                        result = ((value >> c) | (value << (bits - c))) & mask if c else value & mask
                        self.cf = bool(result & SIGN[width])
                    if count == 1:
                        self.of = bool(result & SIGN[width]) != self.cf if op == 0 else bool((result >> (bits - 1) ^ result >> (bits - 2)) & 1)
                    self.unsupported_flags.difference_update(("cf", "of"))
                    return result
                if op in (2, 3):  # rcl / rcr through carry
                    total = bits + 1
                    c = count % total
                    wide = value | (1 << bits if self.cf else 0)
                    if op == 2:
                        wide = ((wide << c) | (wide >> (total - c))) & ((1 << total) - 1) if c else wide
                    else:
                        wide = ((wide >> c) | (wide << (total - c))) & ((1 << total) - 1) if c else wide
                    self.cf = bool(wide >> bits & 1)
                    result = wide & mask
                    if count == 1:
                        self.of = bool(result & SIGN[width]) != self.cf if op == 2 else bool((result >> (bits - 1) ^ result >> (bits - 2)) & 1)
                    self.unsupported_flags.difference_update(("cf", "of"))
                    return result
                if op == 4 or op == 6:  # shl / sal
                    self.cf = bool(value >> (bits - count) & 1) if count <= bits else False
                    result = (value << count) & mask
                elif op == 5:  # shr
                    self.cf = bool(value >> (count - 1) & 1) if count <= bits else False
                    result = (value >> count) & mask if count < bits else 0
                else:  # sar
                    signed = value - (1 << bits) if value & SIGN[width] else value
                    self.cf = bool(signed >> (count - 1) & 1)
                    result = (signed >> count) & mask
                self.zf = result == 0
                self.sf = bool(result & SIGN[width])
                self.pf = bin(result & 0xFF).count("1") % 2 == 0
                if count == 1:
                    self.of = (bool(result & SIGN[width]) != self.cf if op in (4, 6)
                               else bool(value & SIGN[width]) if op == 5 else False)
                self.unsupported_flags.difference_update(
                    ("cf", "of", "zf", "sf", "pf"))
                self.unsupported_flags.update(("af",))
                return result
            src_size = {0x10: 2, 0x11: 4, 0x12: 8, 0x13: 4,
                        0x14: 8, 0x15: 8, 0x20: 2, 0x21: 4,
                        0x22: 8, 0x23: 4, 0x24: 8, 0x25: 8,
                        0x30: 2, 0x31: 4, 0x32: 8, 0x33: 4,
                        0x34: 8, 0x35: 8}[opcode]
            dst_size = {0x10: 1, 0x11: 1, 0x12: 1, 0x13: 2,
                        0x14: 2, 0x15: 4, 0x20: 1, 0x21: 1,
                        0x22: 1, 0x23: 2, 0x24: 2, 0x25: 4,
                        0x30: 1, 0x31: 1, 0x32: 1, 0x33: 2,
                        0x34: 2, 0x35: 4}[opcode]
            first = vec_read(self, dest, 32)
            lanes = []
            for x in lane_values(first, src_size, 32):
                value = signed_lane(x, src_size)
                if 'trunc' == 'trunc':
                    lanes.append(value)
                elif 'trunc' == 'usat':
                    lanes.append(saturate(value, dst_size,
                                          False))
                else:
                    lanes.append(saturate(value, dst_size,
                                          True))
            count = 32 // src_size
            size = dst_size
            value = pack_lanes(lanes, dst_size)
            nbytes = count * dst_size
            if not hasattr(self, "kregs"):
                self.kregs = [0] * 8
            old = self.memory.read(mem_addr(), nbytes)
            lanes = lane_values(value, size, nbytes)
            old_lanes = lane_values(old, size, nbytes)
            out = [lanes[i] if self.kregs[1] >> i & 1
                   else old_lanes[i] for i in range(len(lanes))]
            self.memory.write(mem_addr(), nbytes,
                              pack_lanes(out, size))
        else:
            raise Halt("unmodelled operation %s at %#x" % (op, row.va))

    def vector(self, operand):
        if operand[0] == "x":
            return self.xmm[operand[1]]
        return int.from_bytes(self.memory.bytes_at(self.address(operand), 16), "little")


