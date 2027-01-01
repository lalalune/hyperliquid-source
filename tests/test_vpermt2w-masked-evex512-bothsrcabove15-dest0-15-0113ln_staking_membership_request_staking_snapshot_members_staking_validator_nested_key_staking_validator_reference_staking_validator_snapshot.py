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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
INDEX = [0, 31, 32, 63, 64, 127, 65535, 65, 307, 344, 381, 418, 455, 492, 529, 566, 603, 640, 677, 714, 751, 788, 825, 862, 899, 936, 973, 1010, 1047, 1084, 1121, 1158]
TABLE1 = [4097, 4100, 4103, 4106, 4109, 4112, 4115, 4118, 4121, 4124, 4127, 4130, 4133, 4136, 4139, 4142, 4145, 4148, 4151, 4154, 4157, 4160, 4163, 4166, 4169, 4172, 4175, 4178, 4181, 4184, 4187, 4190]
TABLE2 = [32768, 32773, 32778, 32783, 32788, 32793, 32798, 32803, 32808, 32813, 32818, 32823, 32828, 32833, 32838, 32843, 32848, 32853, 32858, 32863, 32868, 32873, 32878, 32883, 32888, 32893, 32898, 32903, 32908, 32913, 32918, 32923]
def model(index, t1, t2, mask, z):
    table = t1 + t2; out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(table[index[lane] & 63])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 125, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 125, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 125, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 125, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 67, 125, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 197, 125, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 125, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 125, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 125, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 125, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 65, 125, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 71, 125, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2w", ("x", a), b, 32, cc, size))
                base = [98, 178, 245, 66, 125, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 64), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (4, 124), (4, 126), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1<<32)-1, 0xAAAAAAAA, 0x55555555, (1<<31)|1, 255, 0xFF0000FF, 0x01234567]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 245, 66, 125, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(INDEX, TABLE1, TABLE2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 245, 194, 125, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<32)-1}, zmm={15: pack(TABLE1), 31: pack(INDEX)})
                m.step(dec(mod, [98, 18, 133, 199, 125, 255]))
                self.assertEqual(m.zmm[15], model(INDEX, TABLE1, INDEX, (1<<32)-1, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(TABLE1), 16: pack(INDEX)})
                m.step(dec(mod, [98, 178, 253, 65, 125, 192]))
                self.assertEqual(m.zmm[0], model(INDEX, TABLE1, INDEX, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(TABLE1), 29: pack(INDEX), 20: pack(TABLE2)})
                m.step(dec(mod, [98, 50, 149, 67, 125, 204]))
                self.assertEqual(m.zmm[9], model(INDEX, TABLE1, TABLE2, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<32)-1}, zmm={8: pack(TABLE1), 20: pack(INDEX), 29: pack(TABLE2)})
                m.step(dec(mod, [98, 18, 221, 197, 125, 197]))
                self.assertEqual(m.zmm[8], model(INDEX, TABLE1, TABLE2, (1<<32)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1<<32)-1}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 66, 125, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, TABLE1[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, TABLE1[31])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, TABLE2[0])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, TABLE2[31])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFF, TABLE1[0])
            self.assertEqual((m.zmm[2] >> 80) & 0xFFFF, TABLE1[63 & 31] if False else TABLE2[31])
            self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, (1<<32)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 66, 125, 210])); self.assertEqual(m.zmm[2], pack(TABLE1))
            m = machine(mod, k={2: 0}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 194, 125, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<31}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 66, 125, 210]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, (TABLE1 + TABLE2)[INDEX[31] & 63])
            self.assertEqual(m.zmm[2] & ((1<<496)-1), pack(TABLE1) & ((1<<496)-1))
if __name__ == "__main__": unittest.main()
