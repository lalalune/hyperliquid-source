#!/usr/bin/env python3
"""RE-004 #3908: interpret #115 float_to_decimal_common_exact<f64> 0x167bc20 from
its entry, with its Grisu, Dragon, bignum and rendering callees, and bind the
exact-mode tie rule to the bytes of the Dragon epilogue.

The pinned ELF is read as data and interpreted with tools/x86_115.py. The node is
never executed. Three register forms that the shared decoder refuses inside the
vector loop of Big32x40::mul_pow2 0x167de30 (movss xmm, xmm; psrld xmm, xmm;
pslld xmm, xmm) are decoded here; tools/x86_115.py is not changed.

    python3 -B verify.py            # derive everything; vectors.tsv must match
    python3 -B verify.py --write    # regenerate vectors.tsv

The oracle is exact rational arithmetic (fractions are not needed: integer
scaling) with round-half-to-even, cross-checked with CPython's '%.*f'.
"""

import argparse
import collections
import hashlib
import math
import pathlib
import struct
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

sys.set_int_max_str_digits(0)   # the precision 0x8000 rows have 32,770-digit quotients

TSV = HERE / "vectors.tsv"

# --- addresses (linked VAs of #115) -------------------------------------------

EXACT = 0x167BC20          # float_to_decimal_common_exact<f64> (RE-002 source match)
DISPLAY = 0x1688740        # <f64 as Display>::fmt
GRISU = 0x1682EE0          # Grisu format_exact_opt, slot 0x64e1e70
DIGITS = 0x1680EB0         # digits_to_dec_str, slot 0x64e1e78
DRAGON = 0x1683960         # Dragon format_exact, slot 0x64e1e80
POSSIBLY_ROUND = 0x1686300
MUL_POW10 = 0x1685BD0
MUL_POW2 = 0x167DE30
PAD = 0x167EED0            # Formatter::pad_formatted_parts
WRITE_PARTS = 0x167F130    # Formatter::write_formatted_parts

EXTENTS = {
    EXACT: 0x167C039, DISPLAY: 0x1688774, GRISU: 0x16832E8, DIGITS: 0x1681017,
    DRAGON: 0x16848E3, POSSIBLY_ROUND: 0x16864A1, MUL_POW10: 0x1686057,
    MUL_POW2: 0x167E026, PAD: 0x167F12A, WRITE_PARTS: 0x167F3C4,
}
SLOTS = {0x64E1E70: GRISU, 0x64E1E78: DIGITS, 0x64E1E80: DRAGON}
PANIC_SLOTS = {0x64DF570: "slice index", 0x64DF620: "bounds check", 0x64DF730: "panic"}

GRISU_CALL = 0x167BE7A     # call [0x64e1e70]: rcx = maxlen, r8w = limit
GRISU_NONE = 0x167BF16     # Dragon call block: Grisu stored None
FINAL_CMP = 0x1684583      # Dragon: compare remainder with 5 * scale
EQUAL = 0x16845CE          # ... all digits equal (exact half)
EQUAL_EMPTY = 0x16845D2    # ... and no digit generated: len = 0, no rounding
PARITY = 0x16845E7         # testb $1, (r15, rdi): last generated digit odd?
ROUND_UP = 0x16845F2       # round_up of the digit buffer
EXACT_END = 0x168445E      # remainder reached zero inside the digit loop
VEC_SETUP = 0x167DF48      # first refused instruction: movss xmm1, xmm3
VEC_BODY = 0x167DF50       # one round of the vector bit-shift loop
LOCAL_PCS = (0x167DF48, 0x167DF4C, 0x167DF6B, 0x167DF6F, 0x167DF73, 0x167DF7B)

# Byte patches. Each replaces target bytes of the Dragon epilogue or mul_pow2.
CONTROLS = {
    "parity inverted": {0x16845ED: 0x85},          # je -> jne at 0x16845ec
    "ties toward zero": {0x16845EB: 0x00},         # testb $0 -> the je always jumps
    "ties up when len > 0": {0x16845ED: 0x80},     # je -> jo (OF = 0 after test: never)
    "len guard dropped": {0x16845D0: 0xEB},        # je 0x16845da -> jmp 0x16845da
    "equal as greater": {0x16845A4: 0x4D},         # je 0x16845ce -> je 0x16845f2
}
CONTROL_RULE = {
    "parity inverted": "odd",
    "ties toward zero": "down",
    "ties up when len > 0": "up-nonempty",
    "len guard dropped": "panic-empty",
    "equal as greater": "up",
}
SCALAR_ONLY = {0x167DF18: 0xE9, 0x167DF19: 0x83, 0x167DF1A: 0x00, 0x167DF1B: 0x00,
               0x167DF1C: 0x00, 0x167DF1D: 0x90}   # jb 0x167dfa0 -> jmp 0x167dfa0; nop
VARIANTS = ("movss no-op", "psrld arithmetic", "shifts swapped")

# --- emulated Formatter ---------------------------------------------------------

FMT = X.HEAP_BASE + 0x100
VTABLE = X.HEAP_BASE + 0x200
VALUE = X.HEAP_BASE + 0x300
SINK = 0x51DE0000
WRITE_STR, WRITE_CHAR, WRITE_FMT = 0xF00D0000, 0xF00D0008, 0xF00D0010
FLAGS = 0x70000020         # flags word of template 0x459898: fill ' ', no alignment, precision set
PLUS = 1 << 21             # '+' flag, read by 0x1688740 as (flags >> 21) & 1
STEP_LIMIT = 40_000_000


class Fail(Exception):
    pass


Result = collections.namedtuple("Result", "text path decision rounds local args err")


def need(cond, why):
    if not cond:
        raise Fail(why)


def as_bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def as_float(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


# --- local decoding --------------------------------------------------------------

SHARED_DECODE = X.decode
REGISTER_FORMS = {b"\xf3\x0f\x10": "movss_rr", b"\x66\x0f\xd2": "psrld_rr", b"\x66\x0f\xf2": "pslld_rr"}


def decode_with_register_forms(read, va):
    """The shared decoder; an instruction it refuses may only be one of the three
    register-to-register forms without REX (ModRM mod = 3)."""
    try:
        return SHARED_DECODE(read, va)
    except X.EvidenceError as refusal:
        head = bytes(read(va, 4))
        name = REGISTER_FORMS.get(head[:3])
        if name is None or head[3] < 0xC0:
            raise refusal
        return X.Insn(va, 4, name, ("x", (head[3] >> 3) & 7), ("x", head[3] & 7), 16)


class Interp(X.Machine):
    """x86_115.Machine plus the three register forms. `variant` selects a
    deliberately wrong semantics for the negative controls."""

    variant = None

    def step(self, row):
        if row.va == VEC_BODY:
            self.rounds += 1
        elif row.va == GRISU_CALL:
            limit = self.regs[X.R8] & 0xFFFF
            self.args = (self.regs[X.RCX], limit - 0x10000 if limit & 0x8000 else limit)
        return super().step(row)

    def step_vector(self, row, op):
        if op == "movss_rr":
            # Low dword from the source register; the upper 96 bits of the destination stay.
            if self.variant != "movss no-op":
                dst = row.a[1]
                self.xmm[dst] = (self.xmm[dst] >> 32 << 32) | (self.xmm[row.b[1]] & 0xFFFFFFFF)
            return
        if op in ("psrld_rr", "pslld_rr"):
            # Each 32-bit lane shifted by the count in the low quadword of the source;
            # a count above 31 clears the lane.
            dst = row.a[1]
            count = self.xmm[row.b[1]] & X.MASK[8]
            left = (op == "pslld_rr") != (self.variant == "shifts swapped")
            packed = 0
            for lane in range(4):
                v = (self.xmm[dst] >> (32 * lane)) & 0xFFFFFFFF
                if count > 31:
                    v = 0
                elif left:
                    v = (v << count) & 0xFFFFFFFF
                elif self.variant == "psrld arithmetic" and v >> 31:
                    v = ((v - (1 << 32)) >> count) & 0xFFFFFFFF
                else:
                    v >>= count
                packed |= v << (32 * lane)
            self.xmm[dst] = packed
            return
        super().step_vector(row, op)


def write_str(m):
    need(m.regs[X.RDI] == SINK, "write_str on %#x" % m.regs[X.RDI])
    m.out.append(m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]) if m.regs[X.RDX] else b"")
    m.regs[X.RAX] = 0


def refuse(what):
    def hook(m):
        raise Fail("unexpected %s" % what)
    return hook


def panic(what):
    def hook(m):
        raise X.Panicked(what)
    return hook


def libc(img):
    """GLOB_DAT/JUMP_SLOT slots of memcpy, memmove and memset, by dynamic symbol name."""
    dynsym, dynstr = img.named[".dynsym"], img.named[".dynstr"]
    found = {}
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            at = struct.unpack_from("<I", img.blob, dynsym["offset"] + 24 * sym)[0] + dynstr["offset"]
            name = bytes(img.blob[at:img.blob.index(b"\0", at)])
            if name in (b"memcpy", b"memmove", b"memset"):
                found.setdefault(name, []).append(slot)
    return found


def build(img, patches=None, variant=None):
    m = Interp(img, patches)
    m.variant = variant
    m.step_limit = STEP_LIMIT
    m.memory.statics.update(img.relative())
    fake = 0xFEED0000

    def memcpy(mm):
        mm.memory.copy(mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX])
        mm.regs[X.RAX] = mm.regs[X.RDI]

    def memset(mm):
        mm.memory.put_bytes(mm.regs[X.RDI], bytes([mm.regs[X.RSI] & 0xFF]) * mm.regs[X.RDX])
        mm.regs[X.RAX] = mm.regs[X.RDI]

    for name, slots in sorted(libc(img).items()):
        for slot in slots:
            m.memory.statics[slot] = fake
        m.slots[fake] = memset if name == b"memset" else memcpy
        fake += 8
    m.slots[WRITE_STR] = write_str
    m.slots[WRITE_CHAR] = refuse("write_char")
    m.slots[WRITE_FMT] = refuse("write_fmt")
    rel = img.relative()
    stopped = set()
    for slot, what in PANIC_SLOTS.items():
        m.calls[rel[slot]] = m.slots[rel[slot]] = panic(what)
        stopped.add(rel[slot])
    m.real = frozenset(img.starts) - stopped
    return m


def run(m, entry, bits, precision, plus):
    m.memory.reset()
    m.out, m.rounds, m.seen, m.args = [], 0, set(), None
    w = m.memory.write
    w(FMT, 8, SINK)
    w(FMT + 8, 8, VTABLE)
    w(FMT + 0x10, 4, FLAGS | (PLUS if plus else 0))
    w(FMT + 0x14, 2, 0)
    w(FMT + 0x16, 2, precision)
    for i, v in enumerate((0, 0, 1, WRITE_STR, WRITE_CHAR, WRITE_FMT)):
        w(VTABLE + 8 * i, 8, v)
    w(VALUE, 8, bits)
    m.xmm = [X.POISON | X.POISON << 64] * 16
    m.xmm[0] = bits
    if entry == EXACT:
        args = {X.RDI: FMT, X.RSI: int(plus), X.RDX: precision}
    else:
        args = {X.RDI: VALUE, X.RSI: FMT}
    rax = m.run(entry, args)
    need(rax & 0xFF == 0, "fmt::Error returned")
    return b"".join(m.out).decode("ascii")


def path_of(m):
    seen = m.seen
    if GRISU not in seen:
        return "special", "-"
    if GRISU_NONE not in seen:
        return "grisu", "-"
    need(DRAGON in seen, "Grisu None without Dragon")
    if EXACT_END in seen:
        return "dragon", "exact"
    need(FINAL_CMP in seen, "Dragon without its final compare")
    if EQUAL in seen:
        if EQUAL_EMPTY in seen:
            return "dragon", "equal-empty"
        need(PARITY in seen, "equal without the parity test")
        return "dragon", "equal-odd" if ROUND_UP in seen else "equal-even"
    return "dragon", "greater" if ROUND_UP in seen else "less"


# --- oracle ----------------------------------------------------------------------

def parts(bits):
    """(negative, kind, numerator, binary exponent) of the exact binary64 value."""
    negative = bool(bits >> 63)
    e, f = (bits >> 52) & 0x7FF, bits & ((1 << 52) - 1)
    if e == 0x7FF:
        return negative, "nan" if f else "inf", 0, 0
    if e == 0:
        return negative, "finite", f, -1074
    return negative, "finite", f | (1 << 52), e - 1075


def decoded_exp(bits):
    """Decoded.exp of flt2dec::decode: mantissa doubled (quadrupled for 2^52), exponent lowered."""
    e, f = (bits >> 52) & 0x7FF, bits & ((1 << 52) - 1)
    if e == 0:
        return -1075
    return e - 1077 if f == 0 else e - 1076   # sete at 0x167bcd8: mantissa == 2^52


def scaled(bits, p):
    """floor(|v| * 10^p), twice the remainder and the denominator."""
    _, _, num, exp = parts(bits)
    n = num * 10 ** p
    if exp >= 0:
        return n << exp, 0, 1
    d = 1 << -exp
    q, r = divmod(n, d)
    return q, 2 * r, d


def is_tie(bits, p):
    neg, kind, num, _ = parts(bits)
    if kind != "finite" or num == 0:
        return False
    _, twice, d = scaled(bits, p)
    return twice == d


def oracle(bits, p, plus, rule="even"):
    negative, kind, num, _ = parts(bits)
    if kind == "nan":
        return "NaN"
    sign = "-" if negative else ("+" if plus else "")
    if kind == "inf":
        return sign + "inf"
    q, twice, d = scaled(bits, p)
    if twice > d:
        up = True
    elif twice < d:
        up = False
    elif rule == "even":
        up = q & 1 == 1
    elif rule == "odd":           # ties round to odd; no digit generated: no rounding
        up = q != 0 and q & 1 == 0
    elif rule == "down":
        up = False
    elif rule == "up":
        up = True
    elif rule == "up-nonempty":   # ties round up unless no digit was generated
        up = q != 0
    else:
        raise ValueError(rule)
    q += up
    s = str(q)
    if p:
        s = s.rjust(p + 1, "0")
        s = s[:-p] + "." + s[-p:]
    return sign + s


def cpython(bits, p, plus):
    return ("%+.*f" if plus else "%.*f") % (p, as_float(bits))


# --- rows --------------------------------------------------------------------------

def stream(tag):
    counter = 0
    while True:
        yield from hashlib.sha256(b"RE-004 exact-mode %s %d" % (tag, counter)).digest()
        counter += 1


def take(gen, n):
    return int.from_bytes(bytes(next(gen) for _ in range(n)), "little")


def rows():
    out = []

    def add(name, value, p, plus=False):
        bits = value if isinstance(value, int) else as_bits(value)
        out.append((name, bits, p, plus))

    def tie(name, m, e, p, plus=False):
        x = math.ldexp(m, e)          # m * 2^e must be exact
        need(math.ldexp(x, -e) == m, "inexact %s" % name)
        add(name, x, p, plus)

    # Exact ties at precision 0: any last digit; 9.5, 19.5, 99.5 and 999.5 carry.
    for v in (0.5, 1.5, 2.5, 3.5, 4.5, 9.5, 19.5, 99.5, 999.5):
        add("tie-p0-%s" % v, v, 0)
    for v in (-0.5, -1.5, -2.5):
        add("tie-p0-neg%s" % -v, v, 0)
    add("tie-p0-2^51+0.5", 2.0 ** 51 + 0.5, 0)
    add("tie-p0-2^52-0.5", 2.0 ** 52 - 0.5, 0)
    add("tie-p0-1e15+0.5", 1e15 + 0.5, 0)
    add("tie-p0-1e15+1.5", 1e15 + 1.5, 0)
    # Ties at precision >= 1: the digit before the 5 is always 2 or 7.
    for v, p in ((0.25, 1), (0.75, 1), (9.75, 1), (-0.25, 1), (0.125, 2), (0.375, 2), (0.625, 2),
                 (0.875, 2), (0.0625, 3), (0.1875, 3), (0.9375, 3), (0.03125, 4), (0.09375, 4)):
        add("tie-p%d-%r" % (p, v), v, p)
    for m in (1, 3, 5, 7):
        tie("tie-p10-%d*2^-11" % m, m, -11, 10)
    tie("tie-p10-neg2^-11", -1, -11, 10)
    tie("tie-p16-2^-17", 1, -17, 16)
    tie("tie-p17-2^-18", 1, -18, 17)
    tie("tie-p20-2^-21", 1, -21, 20)
    tie("tie-p20-3*2^-21", 3, -21, 20)
    tie("tie-p52-2^-53", 1, -53, 52)
    tie("tie-p52-(2^53-1)*2^-53", 2 ** 53 - 1, -53, 52)
    tie("tie-p300-2^-301", 1, -301, 300)
    tie("tie-p300-(2^53-1)*2^-301", 2 ** 53 - 1, -301, 300)
    tie("tie-p1021-2^-1022", 1, -1022, 1021)
    tie("tie-p1073-2^-1074", 1, -1074, 1073)
    tie("tie-p1073-3*2^-1074", 3, -1074, 1073)
    add("tie-p1073-max-subnormal", 0x000FFFFFFFFFFFFF, 1073)
    tie("tie-p0-plus-2.5", 5, -1, 0, True)
    tie("tie-p0-plus-neg2.5", -5, -1, 0, True)
    tie("tie-p0-plus-0.5", 1, -1, 0, True)
    # Neighbours one ulp either side of a tie at the same precision.
    for name, v, p in (("0.5", 0.5, 0), ("2.5", 2.5, 0), ("0.125", 0.125, 2), ("2^-11", 2.0 ** -11, 10),
                       ("2^-53", 2.0 ** -53, 52), ("2^-301", 2.0 ** -301, 300)):
        b = as_bits(v)
        add("pred-of-%s" % name, b - 1, p)
        add("succ-of-%s" % name, b + 1, p)
    add("2^-1073-at-p1073", 2 * 1, 1073)   # 2^-1073 = bits 2: exact, no tie
    add("2^-1072-at-p1073", 4, 1073)
    # Round-up with carry and classic non-ties.
    for v, p in ((0.96875, 1), (9.96875, 1), (0.999, 2), (0.9999999999, 9), (0.05, 1), (0.15, 1), (0.35, 1),
                 (0.45, 1), (2.675, 2), (1.005, 2), (0.4, 0), (-0.4, 0), (0.6, 0), (-0.6, 0), (1e-7, 6),
                 (5e-7, 6), (6e-7, 6), (123.456, 1), (123.456, 3), (123.456, 30)):
        add("p%d-%r" % (p, v), v, p)
    for p in (0, 1, 10, 17, 20, 55, 60, 100):
        add("p%d-0.1" % p, 0.1, p)
    add("p20-1/3", 1 / 3, 20)
    add("p20-2/3", 2 / 3, 20)
    add("p2-1e21", 1e21, 2)
    add("p0-1e22", 1e22, 0)
    add("p1-2^63", 2.0 ** 63, 1)
    add("p0-max", 0x7FEFFFFFFFFFFFFF, 0)
    add("p3-2^259+ulp", 0x5020000000000001, 3)
    add("p10-neg-1e-300", -1e-300, 10)
    add("p1074-2^-1074", 1, 1074)
    add("p1080-max-subnormal", 0x000FFFFFFFFFFFFF, 1080)
    add("p330-2^-1022", 0x0010000000000000, 330)
    # Zero, NaN, infinities, signs.
    for p in (0, 5):
        add("zero-p%d" % p, 0, p)
        add("negzero-p%d" % p, 1 << 63, p)
    add("zero-plus-p2", 0, 2, True)
    add("p1-plus-1.25", 1.25, 1, True)
    add("p1-plus-neg1.25", -1.25, 1, True)
    add("nan-p3", 0x7FF8000000000000, 3)
    add("negnan-p3", 0xFFF8000000000000, 3)
    add("nan-plus-p3", 0x7FF8000000000001, 3, True)
    add("inf-p2", 0x7FF0000000000000, 2)
    add("neginf-p2", 0xFFF0000000000000, 2)
    add("inf-plus-p2", 0x7FF0000000000000, 2, True)
    # The i16 limit: precision 0x7fff gives limit -32767, 0x8000 gives i16::MIN.
    add("p32767-0.5", 0.5, 0x7FFF)
    add("p32768-0.5", 0.5, 0x8000)
    add("p32768-2^-1074", 1, 0x8000)
    # Pseudo-random finite values at precisions 0..39, and random ties.
    g = stream(b"value")
    for i in range(24):
        bits = take(g, 8)
        if (bits >> 52) & 0x7FF == 0x7FF:
            bits ^= 1 << 62
        add("random-%02d" % i, bits, take(g, 1) % 40)
    g = stream(b"tie")
    for i in range(24):
        m = (take(g, 7) & ((1 << 53) - 1)) | 1
        p = take(g, 1) % 61
        tie("random-tie-%02d" % i, m, -(p + 1), p)
    return out


# --- static facts ----------------------------------------------------------------

def insn(img, va):
    off = img.offset(va)
    row = SHARED_DECODE(lambda a, n: img.blob[off + a - va:off + a - va + n], va)
    return row, bytes(img.blob[off:off + row.size]).hex()


def static_facts(img, log):
    for start, end in sorted(EXTENTS.items()):
        need(img.exact_fde(start) == (start, end), "FDE %#x" % start)
    log("FDE extents: " + ", ".join("%#x..%#x (%d B)" % (s, e, e - s) for s, e in sorted(EXTENTS.items())))
    rel = img.relative()
    for slot, target in SLOTS.items():
        need(rel.get(slot) == target, "slot %#x" % slot)
    log("slots: " + ", ".join("%#x -> %#x" % kv for kv in sorted(SLOTS.items())))
    checks = []

    def expect(va, op, test, label):
        row, raw = insn(img, va)
        need(row.op == op and test(row), "%#x is not %s" % (va, label))
        checks.append("%#x %s %s" % (va, raw, label))

    def mem(base, disp):
        return lambda o: o[0] == "m" and o[1] == base and o[4] == disp

    # 0x1688740: precision branch reads Formatter +0x16 and tail-jumps into 0x167bc20.
    expect(0x168874A, "test", lambda r: r.b == ("i", 0x10000000), "test esi, 0x10000000 (precision flag)")
    expect(0x1688750, "jcc", lambda r: r.target == 0x1688762, "jne 0x1688762")
    expect(0x1688762, "shr", lambda r: r.b[1] == 0x15, "shr esi, 0x15 (flag 21: '+')")
    expect(0x1688768, "movzx", lambda r: mem(X.RAX, 0x16)(r.b), "movzx edx, word [rax+0x16] (precision)")
    expect(0x168876F, "jmp", lambda r: r.target == EXACT, "jmp 0x167bc20")
    # 0x167bc20: Grisu first, Dragon when Grisu stores None, then the renderer and 0x167eed0.
    expect(0x167BE7A, "calli", lambda r: r.a[0] == "m" and r.a[4] == 0x64E1E70, "call [0x64e1e70] (Grisu)")
    expect(0x167BE80, "cmp", lambda r: mem(X.RBP, -0xC0)(r.a) and r.b == ("i", 0), "cmp qword [rbp-0xc0], 0")
    expect(0x167BE88, "jcc", lambda r: r.target == GRISU_NONE, "je 0x167bf16 (None)")
    expect(0x167BF2E, "calli", lambda r: r.a[0] == "m" and r.a[4] == 0x64E1E80, "call [0x64e1e80] (Dragon)")
    expect(0x167BECD, "calli", lambda r: r.a[0] == "m" and r.a[4] == 0x64E1E78, "call [0x64e1e78] (digits)")
    expect(0x167BFE7, "call", lambda r: r.target == PAD, "call 0x167eed0")
    expect(0x167BE52, "mov", lambda r: r.b == ("i", 0x8000), "mov r13d, 0x8000 (i16::MIN limit)")
    expect(0x167BE58, "cmov", lambda r: True, "cmovns r13d, eax (limit = -precision when it fits i16)")
    # Dragon epilogue: remainder against 5 * scale, then the tie rule.
    expect(0x16845A3, "jcc", lambda r: r.target == EQUAL, "je 0x16845ce (every digit equal)")
    expect(0x16845AC, "cmp", lambda r: mem(X.RBP, -0x10C)(r.a), "cmp [rbp+rbx-0x10c], ecx (remainder vs 5*scale)")
    expect(0x16845C4, "cmp", lambda r: r.b == ("i", 1), "cmp ecx, 1 (Greater)")
    expect(0x16845C7, "jcc", lambda r: r.target == ROUND_UP, "je 0x16845f2 (round up)")
    expect(EQUAL, "test", lambda r: r.a == ("r", X.RAX) and r.width == 1, "test al, al (al = 1 iff len == 0)")
    expect(0x16845D0, "jcc", lambda r: r.target == 0x16845DA, "je 0x16845da (len > 0)")
    expect(EQUAL_EMPTY, "xor", lambda r: True, "xor r8d, r8d (len 0: return without rounding)")
    expect(PARITY, "test", lambda r: r.b == ("i", 1) and r.width == 1, "testb $1, [r15+rdi] (last digit odd)")
    expect(0x16845EC, "jcc", lambda r: r.target == 0x1684685, "je 0x1684685 (even: no round up)")
    expect(0x1683E4A, "mov", lambda r: r.b == ("i", 1) and r.width == 1, "mov al, 1 (before the digit count)")
    expect(0x1684416, "xor", lambda r: r.a == ("r", X.RAX), "xor eax, eax (after the digit loop)")
    expect(0x16844B9, "lea", lambda r: r.b[1] == X.RBP and r.b[4] == -0x1B0, "lea r13, [rbp-0x1b0] (scale)")
    expect(0x16844D8, "lea", lambda r: r.b[1] == X.RDI and r.b[2] == X.RDI and r.b[3] == 4, "lea rdi, [rdi+rdi*4] (x5)")
    for line in checks:
        log("  " + line)
    # The six refused instructions, all in the vector loop of mul_pow2.
    code = img.blob[img.offset(MUL_POW2):img.offset(MUL_POW2) + (EXTENTS[MUL_POW2] - MUL_POW2) + 16]

    def read(a, n):
        return code[a - MUL_POW2:a - MUL_POW2 + n]
    refused, va = [], MUL_POW2
    while va < EXTENTS[MUL_POW2]:
        try:
            row = SHARED_DECODE(read, va)
        except X.EvidenceError:
            row = decode_with_register_forms(read, va)
            refused.append((va, bytes(read(va, 4)).hex(), row.op))
        va = row.next
    need(va == EXTENTS[MUL_POW2], "mul_pow2 linear decode")
    need(tuple(r[0] for r in refused) == LOCAL_PCS, "refused set %s" % refused)
    log("refused by the shared decoder in 0x167de30, decoded locally: " +
        ", ".join("%#x %s %s" % r for r in refused))
    gate, _ = insn(img, 0x167DF18)
    need(gate.op == "jcc" and gate.target == 0x167DFA0, "vector gate")
    log("vector gate: dec rsi; cmp rsi, 8; jb 0x167dfa0 at 0x167df11..0x167df18 (nine or more digits)")


# --- driver ------------------------------------------------------------------------

def emulate(img, table, entry=EXACT, patches=None, variant=None, local=True):
    m = build(img, patches, variant)
    X.decode = decode_with_register_forms if local else SHARED_DECODE
    out = []
    try:
        for name, bits, p, plus in table:
            try:
                text = run(m, entry, bits, p, plus)
                path, decision = path_of(m)
                out.append(Result(text, path, decision, m.rounds, bool(m.seen & set(LOCAL_PCS)), m.args, None))
            except X.Panicked as e:
                out.append(Result(None, None, None, m.rounds, None, None, "panic: %s" % e))
            except (X.Halt, X.EvidenceError, Fail) as e:
                out.append(Result(None, None, None, m.rounds, None, None, "stopped: %s" % e))
    finally:
        X.decode = SHARED_DECODE
    return out, m.steps


def render(table, results):
    lines = ["name\tbits\tprecision\tsign\tmaxlen\tlimit\tpath\tdecision\trounds\ttext"]
    for (name, bits, p, plus), r in zip(table, results):
        need(r.err is None, "%s: %s" % (name, r.err))
        maxlen, limit = ("-", "-") if r.args is None else r.args
        lines.append("%s\t%016x\t%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s" % (
            name, bits, p, "+" if plus else "-", maxlen, limit, r.path, r.decision, r.rounds, r.text))
    return "\n".join(lines) + "\n"


def patch_sites(img, log):
    """The bytes the controls replace must be the ones the static facts name."""
    original = {0x16845ED: 0x84, 0x16845EB: 0x01, 0x16845D0: 0x74, 0x16845A4: 0x29,
                0x167DF18: 0x0F, 0x167DF19: 0x82, 0x167DF1A: 0x82, 0x167DF1B: 0x00, 0x167DF1C: 0x00,
                0x167DF1D: 0x00}
    for va, byte in original.items():
        need(img.blob[img.offset(va)] == byte, "patch site %#x holds %02x" % (va, img.blob[img.offset(va)]))
    for patches in list(CONTROLS.values()) + [SCALAR_ONLY]:
        need(set(patches) <= set(original), "unchecked patch site")
    log("patch sites hold the expected bytes: " + " ".join("%#x=%02x" % kv for kv in sorted(original.items())))


def tie_rule(name, bits, p, r):
    q, _, _ = scaled(bits, p)
    want = "equal-empty" if q == 0 else ("equal-odd" if q & 1 else "equal-even")
    need(r.path == "dragon", "%s: tie not in Dragon (%s)" % (name, r.path))
    need(r.decision == want, "%s: %s, want %s" % (name, r.decision, want))
    if p >= 1:  # x = m * 2^-(p+1): floor(x * 10^p) = (m * 5^p - 1) / 2 ends in 2 or 7
        need(q % 10 in (2, 7), "%s: digit before the tie %d" % (name, q % 10))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    started = time.time()

    def log(s):
        print(s, flush=True)

    img = X.load_image()
    log("target %s" % X.SHA256)
    static_facts(img, log)
    patch_sites(img, log)

    table = rows()
    results, steps = emulate(img, table)
    tsv = render(table, results)
    if args.write:
        TSV.write_text(tsv, encoding="utf-8")
    need(TSV.read_text(encoding="utf-8") == tsv, "vectors.tsv differs from the derived table")
    log("rows: %d, entry %#x, %d interpreted instructions (vectors.tsv reproduced)" % (len(table), EXACT, steps))

    # 1. Texts against the oracles; the tie branch of every row.
    ties = []
    finite = 0
    for (name, bits, p, plus), r in zip(table, results):
        want = oracle(bits, p, plus)
        need(r.text == want, "%s: %r != oracle %r" % (name, r.text[:80], want[:80]))
        if parts(bits)[1] == "finite" and p <= 2000:
            need(r.text == cpython(bits, p, plus), "%s: CPython differs" % name)
            finite += 1
        if is_tie(bits, p):
            ties.append(name)
            tie_rule(name, bits, p, r)
        else:
            need(not r.decision.startswith("equal"), "%s: equal branch without a tie" % name)
        need(r.local == (r.rounds > 0), "%s: local forms executed %s, rounds %d" % (name, r.local, r.rounds))
        if r.path == "special":
            need(r.args is None, "%s: special value reached Grisu" % name)
        else:
            exp = decoded_exp(bits)
            need(r.args == (21 + (((-12 if exp < 0 else 5) * exp) >> 4), -p if p < 0x8000 else -0x8000),
                 "%s: Grisu arguments %s" % (name, r.args))
    counts = collections.Counter((r.path, r.decision) for r in results)
    log("all %d texts equal the round-half-even oracle; the %d finite rows with precision <= 2000 equal "
        "CPython '%%.*f'" % (len(table), finite))
    log("Grisu arguments of every finite row: maxlen = 21 + ((exp < 0 ? -12 : 5) * exp >> 4) with exp the "
        "decode exponent, limit = -precision below 0x8000 and -32768 from 0x8000")
    log("path/decision: " + ", ".join("%s/%s %d" % (k[0], k[1], v) for k, v in sorted(counts.items())))
    log("ties: %d rows; every one returns None from Grisu and takes the Dragon equal branch: "
        "even %d (no round), odd %d (round up), empty %d (len 0, no round)"
        % (len(ties), counts[("dragon", "equal-even")], counts[("dragon", "equal-odd")],
           counts[("dragon", "equal-empty")]))
    for rule in ("up", "odd", "down"):
        differ = [t[0] for t in table if oracle(t[1], t[2], t[3], rule) != oracle(t[1], t[2], t[3])]
        need(differ and set(differ) <= set(ties), rule)
        log("round-half-%-4s would change %d of the %d tie rows and no other row" % (rule, len(differ), len(ties)))
    loop_rows = [i for i, r in enumerate(results) if r.rounds]
    log("vector loop of 0x167de30: %d rows, %d rounds: %s" % (
        len(loop_rows), sum(results[i].rounds for i in loop_rows),
        ", ".join("%s (%d)" % (table[i][0], results[i].rounds) for i in loop_rows)))

    # 2. The Display entry 0x1688740 reads precision and '+' from the Formatter.
    via, _ = emulate(img, table, entry=DISPLAY)
    for (name, _, _, _), a, b in zip(table, results, via):
        need(b.err is None and a == b, "%s: Display entry differs: %s" % (name, b.err or b.text[:60]))
    log("entry %#x (Formatter precision at +0x16, '+' flag bit 21): all %d rows give the same text, path and rounds"
        % (DISPLAY, len(table)))

    # 3. Controls on the tie rule: each patched binary follows its alternative rule on every row.
    subset = [i for i, r in enumerate(results) if r.path == "dragon" or i % 3 == 0]
    sub_table = [table[i] for i in subset]
    for label, patches in CONTROLS.items():
        rule = CONTROL_RULE[label]
        got, _ = emulate(img, sub_table, patches=patches)
        changed = 0
        for (name, bits, p, plus), r, i in zip(sub_table, got, subset):
            if rule == "panic-empty":
                if is_tie(bits, p) and scaled(bits, p)[0] == 0:
                    need(r.err == "panic: bounds check", "%s under %s: %s" % (name, label, r.err or r.text))
                    changed += 1
                else:
                    need(r.err is None and r.text == results[i].text, "%s under %s" % (name, label))
                continue
            need(r.err is None, "%s under %s: %s" % (name, label, r.err))
            want = oracle(bits, p, plus, rule)
            need(r.text == want, "%s under %s: %r, want %r" % (name, label, r.text[:60], want[:60]))
            changed += r.text != results[i].text
        need(changed > 0, "control %s changes nothing" % label)
        log("control '%s' (%s): %d of %d rows change, every row as %s predicts" % (
            label, " ".join("%#x=%02x" % kv for kv in sorted(patches.items())), changed, len(sub_table),
            "a bounds-check panic on the len-0 ties" if rule == "panic-empty" else "round-half-" + rule))

    # 4. The vector loop: forced scalar path, refusal without local forms, wrong local semantics.
    loop_table = [table[i] for i in loop_rows]
    scalar, _ = emulate(img, loop_table, patches=SCALAR_ONLY)
    for i, r in zip(loop_rows, scalar):
        need(r.err is None and r.text == results[i].text and r.rounds == 0, "scalar path %s" % table[i][0])
    log("jb 0x167dfa0 at 0x167df18 -> jmp 0x167dfa0; nop: the %d loop rows keep their texts with 0 rounds"
        % len(loop_rows))
    bare, _ = emulate(img, loop_table, local=False)
    for i, r in zip(loop_rows, bare):
        need(r.err and "%#x" % VEC_SETUP in r.err, "shared decoder on %s: %s" % (table[i][0], r.err))
    log("shared decoder alone: all %d loop rows stop at %#x (%s)" % (len(loop_rows), VEC_SETUP, bare[0].err))
    for variant in VARIANTS:
        got, _ = emulate(img, loop_table, variant=variant)
        changed = sum(1 for i, r in zip(loop_rows, got) if r.err or r.text != results[i].text)
        need(changed > 0, "variant %s changes nothing" % variant)
        log("local semantics '%s': %d of %d loop rows change" % (variant, changed, len(loop_rows)))

    log("ok")
    print("elapsed %.0f s" % (time.time() - started), file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except Fail as e:
        print("FAIL:", e)
        sys.exit(1)
