import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
MODULES = [staking_admission_gate115, staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115]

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

def reduce_sd(bits, imm):
    sign = bits >> 63 & 1; exp = bits >> 52 & 0x7FF; mant = bits & ((1 << 52) - 1)
    mode = 0 if imm & 4 else imm & 3; frac = imm >> 4
    if exp == 0x7FF and mant:
        return bits | 1 << 51
    if exp == 0x7FF:
        return 0
    if exp:
        sig = (1 << 52) | mant; t = exp - 1023 - 52
    else:
        sig = mant; t = -1074
    num = -sig if sign else sig; shift = t + frac
    if shift >= 0:
        q = num << shift
    else:
        den = 1 << -shift; q = num // den; rem = num - q * den
        if mode == 2 and rem: q += 1
        elif mode == 3 and rem and sign: q += 1
        elif mode == 0 and (2 * rem > den or (2 * rem == den and q & 1)): q += 1
    s = min(t, -frac)
    diff = (num << (t - s)) - (q << (-frac - s))
    if not diff:
        return (1 << 63) if mode == 1 else 0
    dsign = 1 if diff < 0 else 0; aval = abs(diff); e = aval.bit_length() - 1 + s
    up = (mode == 2 and not dsign) or (mode == 1 and dsign)
    down = mode == 3 or (mode == 2 and dsign) or (mode == 1 and not dsign)
    if e >= -1022:
        sh = s - (e - 52)
        if sh >= 0: mant53, rem, den = aval << sh, 0, 1
        else:
            den = 1 << -sh; mant53 = aval // den; rem = aval - mant53 * den
        if rem and (up or (not down and (2 * rem > den or (2 * rem == den and mant53 & 1)))):
            mant53 += 1
        if mant53 >> 53: mant53 >>= 1; e += 1
        return dsign << 63 | (e + 1023) << 52 | mant53 & ((1 << 52) - 1)
    sh = s + 1074
    if sh >= 0: cand, rem, den = aval << sh, 0, 1
    else:
        den = 1 << -sh; cand = aval // den; rem = aval - cand * den
    if rem and (up or (not down and (2 * rem > den or (2 * rem == den and cand & 1)))):
        cand += 1
    if cand >= 1 << 52:
        return dsign << 63 | 1 << 52 | cand & ((1 << 52) - 1)
    return dsign << 63 | cand

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3FF0000000000000 | (0xFF << 300)
UPPER = SRC & ~((1 << 64) - 1) & ((1 << 128) - 1)

class MaskedMemDestAbove15Vreducesd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x57, 0x48, 0x08, 0x10], "vreducesd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 5 << 8 | 0x10 << 16, 8),
                    ([0x62, 0x23, 0xAD, 0x83, 0x57, 0x4C, 0x81, 0x08, 0x05], "vreducesd", 25, ("m", 1, 8, 4, 64, False), 8, 3 | 8 | 26 << 8 | 5 << 16, 9),
                    ([0x62, 0x63, 0x8D, 0x87, 0x57, 0x38, 0xFF], "vreducesd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8 | 0xFF << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x57, 0x48, 0x01, 0xA5], "vreducesd", 17, ("m", 0, None, 1, 8, False), 8, 2 | 5 << 8 | 0xA5 << 16, 8),
                    ([0x62, 0x63, 0x8D, 0x07, 0x57, 0x38, 0x0A], "vreducesd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8 | 10 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x8A, 0x57, 0x48, 0x08, 0x00], "vreducesd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xD5, 0x0A, 0x57, 0x48, 0x08, 0x10]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7), (1, 0xEB),
                                 (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x56), (4, 0x58), (4, 0x0A),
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
                                k={7: mask}, mem={0: (8, 0x3FF8000000000000)})
                    m.step(dec(mod, [0x62, 0x63, 0x8D, p2, 0x57, 0x38, 0x00]))
                    if mask & 1: low = reduce_sd(0x3FF8000000000000, 0)
                    elif zero: low = 0
                    else: low = OLD & ((1 << 64) - 1)
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
                        0x3FF8000000000000, 0x4004000000000000, 0xC004000000000000, 0x3FB999999999999A,
                        0xBFB999999999999A, 0x400921FB54442D18, 0xC00921FB54442D18, 0x426D1A94A2000000,
                        0x3E112E0BE826D695, 0x40F240C9FCB6E5F7, 0xBFE0000000000000, 0x43B0000000000100,
                        0x3690000000000000, 0xB690000000000000, 0x0000000000000001, 0x8000000000000001,
                        0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF, 0x7FF0000000000000, 0xFFF0000000000000,
                        0x7FF8000000000001, 0x7FF0000000000001, 0xFFF4000000001234, 0x000FFFFFFFFFFFFF,
                        0x800FFFFFFFFFFFFF, 0x0010000000000000, 0x3FF0000000000001, 0xBFF0000000000001]
                for mem64 in vals:
                    for imm in [0,1,2,3,4,5,6,7,8,15,16,17,18,19,20,32,35,47,48,127,128,165,240,255,90,0xF3]:
                        m = machine(mod, zmm={31: OLD, 30: SRC},
                                    k={7: 1}, mem={0: (8, mem64)})
                        m.step(dec(mod, [0x62, 0x63, 0x8D, 0x07, 0x57, 0x38, imm]))
                        self.assertEqual(m.zmm[31], reduce_sd(mem64, imm) | UPPER,
                                         (hex(mem64), imm))
                m = machine(mod, zmm={17: OLD, 5: SRC},
                            k={2: 1}, mem={64: (8, 0xC004000000000000)})
                m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x0A, 0x57, 0x48, 0x08, 0x0B]))
                self.assertEqual(m.zmm[17], reduce_sd(0xC004000000000000, 0x0B) | UPPER)
if __name__ == "__main__":
    unittest.main()
