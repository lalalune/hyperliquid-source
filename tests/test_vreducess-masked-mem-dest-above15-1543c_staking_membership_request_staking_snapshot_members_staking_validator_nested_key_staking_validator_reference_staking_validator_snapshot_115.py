import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def _rnd(bits, imm):
    sign = bits >> 31 & 1; exp = bits >> 23 & 0xFF; mant = bits & 0x7FFFFF
    if exp == 0xFF and mant:
        return bits | 0x400000
    if exp == 0xFF or not (exp or mant):
        return bits
    frac = imm >> 4; mode = 0 if imm & 4 else imm & 3
    if exp:
        sig = 0x800000 | mant; shift = exp - 127 - 23 + frac
    else:
        sig = mant; shift = frac - 149
    if shift >= 0:
        num, den = sig << shift, 1
    else:
        num, den = sig, 1 << -shift
    if sign:
        num = -num
    floor_q = num // den; rem = num - floor_q * den
    if mode == 1:
        q = floor_q
    elif mode == 2:
        q = floor_q + (1 if rem else 0)
    elif mode == 3:
        q = floor_q + (1 if rem and sign else 0)
    elif 2 * rem > den or (2 * rem == den and floor_q & 1):
        q = floor_q + 1
    else:
        q = floor_q
    if not q:
        return sign << 31
    aq = abs(q); f = frac
    while not aq & 1:
        aq >>= 1; f -= 1
    bl = aq.bit_length(); e = bl - 1 - f
    mant24 = aq << (24 - bl)
    return sign << 31 | (e + 127) << 23 | mant24 & 0x7FFFFF

def rndscale(bits, imm):
    sign = bits >> 31 & 1; exp = bits >> 23 & 0xFF; mant = bits & 0x7FFFFF
    if exp == 0xFF and mant:
        return bits | 0x400000
    if exp == 0xFF:
        return 0
    if not (exp or mant):
        return 0x80000000 if not imm & 4 and imm & 3 == 1 else 0
    rb = _rnd(bits, imm)
    def scaled(b):
        s = -1 if b >> 31 else 1; e2 = b >> 23 & 0xFF; m2 = b & 0x7FFFFF
        return s * ((0x800000 | m2) << (e2 - 1)) if e2 else s * m2
    diff = scaled(bits) - scaled(rb)
    if not diff:
        return 0x80000000 if not imm & 4 and imm & 3 == 1 else 0
    dsign = 1 if diff < 0 else 0; a = abs(diff); bl = a.bit_length(); e = bl - 1 - 149
    mode = 0 if imm & 4 else imm & 3
    if e < -126:
        return dsign << 31 | a
    shift = bl - 24
    if shift > 0:
        m24 = a >> shift; rem = a & ((1 << shift) - 1); half = 1 << (shift - 1)
        if rem and ((mode == 0 and (rem > half or (rem == half and m24 & 1))) or (mode == 1 and dsign) or (mode == 2 and not dsign)):
            m24 += 1
            if m24 >> 24:
                m24 >>= 1; e += 1
    else:
        m24 = a << -shift
    return dsign << 31 | (e + 127) << 23 | m24 & 0x7FFFFF

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFF & ((1 << 128) - 1)

class MaskedMemDestAbove15Vreducess(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x55, 0x0A, 0x57, 0x48, 0x08, 0x00], "vreducess", 17, ("m", 0, None, 1, 32, False), 4, 2 | 5 << 8, 8),
                    ([0x62, 0x23, 0x2D, 0x83, 0x57, 0x4C, 0x81, 0x10, 0x05], "vreducess", 25, ("m", 1, 8, 4, 64, False), 4, 3 | 8 | 26 << 8 | 5 << 16, 9),
                    ([0x62, 0x63, 0x0D, 0x87, 0x57, 0x38, 0x0F], "vreducess", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 30 << 8 | 15 << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x0A, 0x57, 0x48, 0x02, 0xA5], "vreducess", 17, ("m", 0, None, 1, 8, False), 4, 2 | 5 << 8 | 0xA5 << 16, 8),
                    ([0x62, 0x63, 0x0D, 0x07, 0x57, 0x38, 0x0A], "vreducess", 31, ("m", 0, None, 1, 0, False), 4, 7 | 30 << 8 | 10 << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x8A, 0x57, 0x48, 0x08, 0x00], "vreducess", 17, ("m", 0, None, 1, 32, False), 4, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x55, 0x0A, 0x57, 0x48, 0x08, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x57), (2, 0x51),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x09), (4, 0x0B), (4, 0x27),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: mask}, mem={0: (4, 0x3FC00000)})
                    m.step(dec(mod, [0x62, 0x63, 0x0D, p2, 0x57, 0x38, 0x00]))
                    if mask & 1: low = rndscale(0x3FC00000, 0)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFF
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x3F9E0600, 0xBF9E0600, 0x40200000, 0x40600000, 0xC0200000, 0x3FA00000, 0x3FE00000, 0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0xFFC12345, 0x00000001, 0x80000001, 0x007FFFFF, 0x807FFFFF, 0x3FCCCCCD, 0xBFCCCCCD, 0x7F7FFFFF, 0x4B000001, 0x358637BD, 0xB58637BD, 0x3E800000, 0xBE800000, 0x00800000]
                for mem32 in vals:
                    for imm in [0,1,2,3,4,5,6,7,8,0x10,0x11,0x12,0x13,0x14,0x20,0x23,0x2F,0x30,0x7F,0x80,0xA5,0xF0,0xFF,0x5A]:
                        m = machine(mod, zmm={31: OLD, 30: SRC},
                                    k={7: 1}, mem={0: (4, mem32)})
                        m.step(dec(mod, [0x62, 0x63, 0x0D, 0x07, 0x57, 0x38, imm]))
                        self.assertEqual(m.zmm[31], rndscale(mem32, imm) | UPPER,
                                         (hex(mem32), imm))
                m = machine(mod, zmm={17: OLD, 5: SRC},
                            k={2: 1}, mem={32: (4, 0xC0200000)})
                m.step(dec(mod, [0x62, 0xE3, 0x55, 0x0A, 0x57, 0x48, 0x08, 0x0B]))
                self.assertEqual(m.zmm[17], rndscale(0xC0200000, 0x0B) | UPPER)
if __name__ == "__main__":
    unittest.main()
