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
S1 = [1069547520, 3222274048, 1081081856, 1056964608, 3187671040, 1092616192, 3236954112, 1120436224, 1036831949, 3197737370, 1150963712, 3296325632, 1075838976, 3229614080, 1061158912, 1106771968]
S2 = [1069547520, 3217031168, 1075838976, 3223322624, 1036831949, 2139095040, 4286578688, 2143289345, 2139095041, 0, 2147483648, 1, 1123477881, 3208642560, 1258291201, 2139095039]
OLD = [1091567616, 3239575552, 1090781184, 3238002688, 1088421888, 3234856960, 1085276160, 3231711232, 1082654720, 3228565504, 1073741824, 3214934016, 1056964608, 3204448256, 1093664768, 3242721280]
def model(s1, s2, old, mask, z, imm):
    cnt = imm & 31
    def rot(v):
        return ((v << cnt) | (v >> (32 - cnt))) & 0xFFFFFFFF if cnt else v
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(rot(s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 241, 117, 66, 114, 204, 27], 17, ('x', 4), 434, 7), ([98, 241, 117, 194, 114, 204, 228], 17, ('x', 4), 3658, 7), ([98, 177, 5, 199, 114, 204, 0], 31, ('x', 20), 15, 7), ([98, 241, 125, 65, 114, 200, 255], 16, ('x', 0), 4081, 7), ([98, 145, 117, 66, 114, 207, 78], 17, ('x', 31), 1250, 7), ([98, 177, 61, 67, 114, 200, 27], 24, ('x', 16), 435, 7), ([98, 209, 53, 197, 114, 201, 147], 25, ('x', 9), 2365, 7), ([98, 177, 93, 70, 114, 201, 39], 20, ('x', 17), 630, 7), ([98, 177, 117, 66, 114, 201, 177], 17, ('x', 17), 2834, 7), ([98, 145, 13, 68, 114, 204, 108], 30, ('x', 28), 1732, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprold", ("x", a), b, 64, cc, size))
                base = [98, 241, 117, 66, 114, 204, 27]
                bad = []
                for idx, val in [(1, 240), (1, 242), (1, 243), (1, 113), (1, 225), (1, 245), (1, 249), (2, 245), (2, 116), (2, 118), (2, 119), (2, 113), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 113), (4, 115), (4, 20), (4, 0), (5, 192), (5, 212), (5, 244), (5, 252), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 241, 117, 66, 114, 204, 27]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 241, 117, 194, 114, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                for imm in (0x00, 0x01, 0x1F, 0x20, 0x21, 0x3F, 0xE4, 0xFF, 0x9B):
                    raw = list([98, 241, 117, 66, 114, 204, 27]); raw[6] = imm
                    m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(OLD), 4: pack(S2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFFFF, 0, imm), hex(imm))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 177, 117, 66, 114, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0, 0xB1))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 209, 53, 197, 114, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1, 0x93))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 177, 5, 199, 114, 204, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1, 0x00))
if __name__ == "__main__": unittest.main()
