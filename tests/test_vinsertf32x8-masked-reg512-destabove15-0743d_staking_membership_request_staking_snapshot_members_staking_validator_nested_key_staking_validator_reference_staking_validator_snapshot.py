import sys, unittest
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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [1065353216, 1082196225, 1099039234, 1115882243, 1132725252, 1149568261, 1166411270, 1183254279, 1200097288, 1216940297, 1233783306, 1250626315, 1267469324, 1284312333, 1301155342, 1317998351]
S2 = [1073741824, 1107427842, 1141113860, 1174799878, 1208485896, 1242171914, 1275857932, 1309543950]
OLD = [3212836864, 3263365891, 3313894918, 3364423945, 3414952972, 3465481999, 3516011026, 3566540053, 3617069080, 3667598107, 3718127134, 3768656161, 3819185188, 3869714215, 3920243242, 3970772269]
def model(s1, s2, old, mask, z, imm0):
    out = []
    for lane in range(16):
        if imm0:
            cand = s1[lane] if lane < 8 else s2[lane - 8]
        else:
            cand = s2[lane] if lane < 8 else s1[lane]
        if mask >> lane & 1: out.append(cand)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 85, 74, 26, 204, 1], 17, ('x', 4), 594, 7), ([98, 227, 85, 202, 26, 204, 1], 17, ('x', 4), 602, 7), ([98, 35, 93, 199, 26, 252, 0], 31, ('x', 20), 335, 7), ([98, 227, 125, 73, 26, 192, 0], 16, ('x', 0), 1, 7), ([98, 131, 85, 74, 26, 207, 1], 17, ('x', 31), 594, 7), ([98, 35, 125, 67, 26, 192, 0], 24, ('x', 16), 259, 7), ([98, 67, 53, 205, 26, 201, 0], 25, ('x', 9), 157, 7), ([98, 163, 117, 198, 26, 225, 1], 20, ('x', 17), 798, 7), ([98, 163, 117, 66, 26, 201, 1], 17, ('x', 17), 786, 7), ([98, 3, 29, 68, 26, 244, 1], 30, ('x', 28), 964, 7), ([98, 227, 85, 74, 26, 204, 0], 17, ('x', 4), 82, 7), ([98, 227, 85, 74, 26, 204, 3], 17, ('x', 4), 594, 7), ([98, 227, 85, 74, 26, 204, 2], 17, ('x', 4), 82, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vinsertf32x8", ("x", a), b, 64, cc, size))
                base = [98, 227, 85, 74, 26, 204, 1]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 24), (4, 25), (4, 27), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    for raw, z, imm0 in (([98, 227, 85, 74, 26, 204, 1], 0, 1), ([98, 227, 85, 202, 26, 204, 1], 1, 1), ([98, 227, 85, 74, 26, 204, 0], 0, 0)):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2) | (0xDEAD << 256)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, z, imm0), (hex(mask), z, imm0))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, z, imm0) & ((1 << 128) - 1))
                # alias dest=src1=src2 (ymm17 low half), imm=1
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 117, 66, 26, 201, 1]))
                self.assertEqual(m.zmm[17], model(S1, S1[:8], S1, 0xB0B0, 0, 1))
                # dest25 src1=src2=9, k5, zeroing, imm=0
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S1)})
                m.step(dec(mod, [98, 67, 53, 205, 26, 201, 0]))
                self.assertEqual(m.zmm[25], model(S1, S1[:8], OLD, 0xC0C0, 1, 0))
                # dest31 src1=src2=20, k7, zeroing, imm=0
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 93, 199, 26, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1[:8], OLD, 0xF0F0, 1, 0))
                # dest16 src1=src2=0, k1, merging, imm=0
                m = machine(mod, k={1: 0x00FF}, zmm={16: pack(OLD), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 125, 73, 26, 192, 0]))
                self.assertEqual(m.zmm[16], model(S2 + [0] * 8, S2, OLD, 0x00FF, 0, 0))
if __name__ == "__main__": unittest.main()
