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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [4613937818241073152, 13836183955189006336, 4604930618986332160, 0, 18442240474082181120, 9223372036854775809, 4623226492472524800, 4609434218613702655]
S2 = [4607182418800017408, 13832806255468478464, 4611686018427387904, 9223372036854775808, 9218868437227405312, 9221120237041090561, 18442240474082181121, 4503599627370495]
OLD = [4607482658775175441, 13831154935605109282, 4612586738352862003, 4603879779073279044, 4617690817930548565, 13827852295878370918, 4622794897508235127, 4600577139346540680]
def _getmant_model(x, imm):
    import math
    sign = x >> 63; exp = (x >> 52) & 0x7FF; frac = x & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return x | 0x0008000000000000
    sc = (imm >> 2) & 3; interv = imm & 3
    if sign and sc >= 2 and (exp or frac): return 0xFFF8000000000000
    out_sign = sign if sc in (0, 2) else 0
    if exp == 0x7FF or (exp == 0 and frac == 0):
        return out_sign << 63 | 1023 << 52
    val = struct.unpack('<d', struct.pack('<Q', x & ((1 << 63) - 1)))[0]
    mant, e1 = math.frexp(val)
    sig = mant * 2; e = e1 - 1
    k = -1 if interv == 2 or (interv == 1 and e % 2) or (interv == 3 and sig >= 1.5) else 0
    bits = struct.unpack('<Q', struct.pack('<d', sig * (2.0 ** k)))[0]
    return out_sign << 63 | bits
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(_getmant_model(s2[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 253, 74, 38, 204, 27], 17, ('x', 4), 434, 7), ([98, 227, 253, 202, 38, 204, 228], 17, ('x', 4), 3658, 7), ([98, 35, 253, 207, 38, 252, 0], 31, ('x', 20), 15, 7), ([98, 227, 253, 73, 38, 192, 255], 16, ('x', 0), 4081, 7), ([98, 131, 253, 74, 38, 207, 78], 17, ('x', 31), 1250, 7), ([98, 35, 253, 75, 38, 192, 27], 24, ('x', 16), 435, 7), ([98, 67, 253, 205, 38, 201, 147], 25, ('x', 9), 2365, 7), ([98, 163, 253, 78, 38, 225, 39], 20, ('x', 17), 630, 7), ([98, 163, 253, 74, 38, 201, 177], 17, ('x', 17), 2834, 7), ([98, 3, 253, 76, 38, 244, 108], 30, ('x', 28), 1732, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetmantpd", ("x", a), b, 64, cc, size))
                base = [98, 227, 253, 74, 38, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 225), (1, 243), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 245), (2, 189), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 39), (4, 37), (4, 112), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 43690, 21845, 129, 15420, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 74, 38, 204, 27]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 202, 38, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 253, 74, 38, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0, 0xB1))
                for imm in range(256):
                    raw = list([98, 227, 253, 74, 38, 204, 27]); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={17: pack(OLD), 4: pack(S2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFF, 0, imm), hex(imm))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 253, 205, 38, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1, 0x93))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 253, 207, 38, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1, 0x00))
if __name__ == "__main__": unittest.main()
