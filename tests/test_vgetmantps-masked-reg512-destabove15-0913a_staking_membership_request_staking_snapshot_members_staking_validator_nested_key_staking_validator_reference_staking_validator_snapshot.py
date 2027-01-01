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
S1 = [1065353216, 1069547520, 1073741824, 1077936128, 1056964608, 1061158912, 3217031168, 3233808384, 1067450368, 1082130432, 3204448256, 1094713344, 0, 2147483648, 2139095040, 4286578688]
S2 = [2143289344, 4290847557, 2139095041, 8388607, 1, 4194304, 8388608, 1069547519, 1069547521, 2147483649, 4286578689, 2139095039, 3223322624, 1048576000, 1120403456, 3267887104]
OLD = [1056964608, 1057030401, 1057096194, 1057161987, 1057227780, 1057293573, 1057359366, 1057425159, 1057490952, 1057556745, 1057622538, 1057688331, 1057754124, 1057819917, 1057885710, 1057951503]
def getmant_lane(bits, imm):
    sign, exp, frac = bits >> 31, (bits >> 23) & 0xFF, bits & 0x7FFFFF
    interv, sign_ctrl = imm & 3, imm >> 2 & 3
    if exp == 0xFF and frac: return bits | 0x00400000
    if sign_ctrl >= 2 and sign and (exp or frac): return 0xFFC00000
    out_sign = sign if sign_ctrl in (0, 2) else 0
    if exp == 0xFF or (exp == 0 and frac == 0): return (out_sign << 31) | 0x3F800000
    if exp: nfrac, unbiased = frac, exp - 127
    else:
        bl = frac.bit_length()
        nfrac = (frac << (24 - bl)) & 0x7FFFFF
        unbiased = bl - 1 - 149
    k = 0 if interv == 0 else (-1 if unbiased % 2 else 0) if interv == 1 else -1 if interv == 2 else (-1 if nfrac >= 0x400000 else 0)
    return (out_sign << 31) | ((127 + k) << 23) | nfrac
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(getmant_lane(s2[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 125, 74, 38, 204, 27], 17, ('x', 4), 434, 7), ([98, 227, 125, 202, 38, 204, 228], 17, ('x', 4), 3658, 7), ([98, 35, 125, 207, 38, 252, 0], 31, ('x', 20), 15, 7), ([98, 227, 125, 73, 38, 192, 255], 16, ('x', 0), 4081, 7), ([98, 131, 125, 74, 38, 207, 78], 17, ('x', 31), 1250, 7), ([98, 35, 125, 75, 38, 192, 27], 24, ('x', 16), 435, 7), ([98, 67, 125, 205, 38, 201, 147], 25, ('x', 9), 2365, 7), ([98, 163, 125, 78, 38, 225, 39], 20, ('x', 17), 630, 7), ([98, 163, 125, 74, 38, 201, 177], 17, ('x', 17), 2834, 7), ([98, 3, 125, 76, 38, 244, 108], 30, ('x', 28), 1732, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetmantps", ("x", a), b, 64, cc, size))
                base = [98, 227, 125, 74, 38, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 37), (4, 112), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 125, 74, 38, 204, 27]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 125, 202, 38, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 125, 74, 38, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0, 0xB1))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 125, 205, 38, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1, 0x93))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 125, 207, 38, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1, 0x00))
    def test_anchors(self):
        import struct as _st
        def fb(x): return _st.unpack('<I', _st.pack('<f', x))[0]
        anchors = [(fb(1.5), 3, fb(0.75)), (fb(1.25), 3, fb(1.25)), (fb(2.0), 1, fb(0.5)), (fb(4.0), 1, fb(1.0)), (fb(0.5), 1, fb(0.5)), (fb(1.5), 2, fb(0.75)), (fb(-1.5), 0, fb(-1.5)), (fb(-1.5), 4, fb(1.5)), (fb(-1.5), 8, 0xFFC00000), (0x80000000, 8, 0xBF800000), (0x80000000, 12, 0x3F800000), (0x00000000, 2, 0x3F800000), (0x7F800000, 2, 0x3F800000), (0xFF800000, 8, 0xFFC00000), (0x7F800001, 15, 0x7FC00001), (0x007FFFFF, 0, 0x3FFFFFfe), (0x00400000, 1, 0x3F000000), (fb(-1.5), 0xF4, fb(1.5)), (fb(3.0), 0xE1, fb(0.75))]
        for mod in MODULES:
            for bits, imm, want in anchors:
                m = machine(mod, k={2: 0x01}, zmm={17: pack(OLD), 4: bits})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x4A, 0x26, 0xCC, imm]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, want, (hex(bits), hex(imm)))
if __name__ == "__main__": unittest.main()
