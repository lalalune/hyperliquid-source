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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [1098907648, 3212836864, 1048576000, 3196059648, 1149243392, 1900671690, 8388608, 2147483649, 1036831949, 3184315597, 1088421888, 3235905536, 1061158912, 3208642560, 1206984704, 2143363909]
S2 = [0, 2147483648, 2139095040, 4286578688, 2139095041, 4290772992, 1069547520, 3217031168, 1056964608, 3204448256, 1075838976, 1080872141, 3228355789, 1, 1120436224, 3267985408]
OLD = [1091567616, 3239575552, 1090781184, 3238002688, 1088421888, 3234856960, 1085276160, 3231711232, 1082654720, 3228565504, 1073741824, 3214934016, 1056964608, 3204448256, 1093664768, 3242721280]
from fractions import Fraction as _Fr
def _red(bits32, imm):
    sign = bits32 >> 31; exp = (bits32 >> 23) & 0xFF; frac = bits32 & 0x7FFFFF
    if exp == 0xFF: return (bits32 | 0x400000) if frac else 0
    mant = (0x800000 | frac) if exp else frac
    e = (exp - 150) if exp else -149
    x = _Fr(mant << e, 1) if e >= 0 else _Fr(mant, 1 << -e)
    if sign: x = -x
    m = imm >> 4; mode = 0 if imm & 4 else imm & 3
    step = _Fr(1, 1 << m); q = x / step
    fl = q.numerator // q.denominator; fr = q - fl
    if mode == 0: r = fl + (1 if (fr > _Fr(1,2) or (fr == _Fr(1,2) and fl % 2)) else 0)
    elif mode == 1: r = fl
    elif mode == 2: r = fl + (1 if fr else 0)
    else: r = int(q)
    diff = x - r * step
    if diff == 0: return 0x80000000 if mode == 1 else 0
    sign = 1 if diff < 0 else 0; a = abs(diff)
    e = a.numerator.bit_length() - a.denominator.bit_length()
    while _Fr(2) ** e > a: e -= 1
    while _Fr(2) ** (e + 1) <= a: e += 1
    k = (e - 23) if e >= -126 else -149
    scaled = a / _Fr(2) ** k
    fl = scaled.numerator // scaled.denominator; fr = scaled - fl
    if mode == 0: inc = 1 if (fr > _Fr(1,2) or (fr == _Fr(1,2) and fl % 2)) else 0
    elif mode == 1: inc = sign if fr else 0
    elif mode == 2: inc = (1 - sign) if fr else 0
    else: inc = 0
    mant = fl + inc
    if e >= -126:
        if mant >> 24: mant >>= 1; e += 1
        return (sign << 31) | ((e + 127) << 23) | (mant & 0x7FFFFF)
    return (sign << 31) | mant
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(_red(s2[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 125, 74, 86, 204, 18], 17, ('x', 4), 290, 7), ([98, 227, 125, 202, 86, 204, 228], 17, ('x', 4), 3658, 7), ([98, 35, 125, 207, 86, 252, 0], 31, ('x', 20), 15, 7), ([98, 227, 125, 73, 86, 192, 255], 16, ('x', 0), 4081, 7), ([98, 131, 125, 74, 86, 207, 78], 17, ('x', 31), 1250, 7), ([98, 35, 125, 75, 86, 192, 27], 24, ('x', 16), 435, 7), ([98, 67, 125, 205, 86, 201, 147], 25, ('x', 9), 2365, 7), ([98, 163, 125, 78, 86, 225, 39], 20, ('x', 17), 630, 7), ([98, 163, 125, 74, 86, 201, 177], 17, ('x', 17), 2834, 7), ([98, 3, 125, 76, 86, 244, 108], 30, ('x', 28), 1732, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vreduceps", ("x", a), b, 64, cc, size))
                base = [98, 227, 125, 74, 86, 204, 18]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 87), (4, 85), (4, 112), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 125, 74, 86, 204, 18]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x12), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x12) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 125, 202, 86, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 125, 74, 86, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0, 0xB1))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 125, 205, 86, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1, 0x93))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 125, 207, 86, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1, 0x00))
if __name__ == "__main__": unittest.main()
