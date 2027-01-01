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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
INDEX = [0, 63, 64, 127, 128, 255, 65, 192, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
TABLE1 = [1, 4, 7, 10, 13, 16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61, 64, 67, 70, 73, 76, 79, 82, 85, 88, 91, 94, 97, 100, 103, 106, 109, 112, 115, 118, 121, 124, 127, 130, 133, 136, 139, 142, 145, 148, 151, 154, 157, 160, 163, 166, 169, 172, 175, 178, 181, 184, 187, 190]
TABLE2 = [200, 195, 190, 185, 180, 175, 170, 165, 160, 155, 150, 145, 140, 135, 130, 125, 120, 115, 110, 105, 100, 95, 90, 85, 80, 75, 70, 65, 60, 55, 50, 45, 40, 35, 30, 25, 20, 15, 10, 5, 0, 251, 246, 241, 236, 231, 226, 221, 216, 211, 206, 201, 196, 191, 186, 181, 176, 171, 166, 161, 156, 151, 146, 141]
def model(index, t1, t2, mask, z):
    table = t1 + t2; out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(table[index[lane] & 127])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 125, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 125, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 125, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 125, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 125, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 125, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 125, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 125, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 125, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 125, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 125, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 125, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2b", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 66, 125, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 116), (2, 118), (2, 119), (2, 113), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 124), (4, 126), (4, 117), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1<<64)-1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1<<63)|1, 255, 0xFF000000000000FF, 0x0123456789ABCDEF]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(INDEX, TABLE1, TABLE2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 117, 194, 125, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<64)-1}, zmm={15: pack(TABLE1), 31: pack(INDEX)})
                m.step(dec(mod, [98, 18, 5, 199, 125, 255]))
                self.assertEqual(m.zmm[15], model(INDEX, TABLE1, INDEX, (1<<64)-1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(TABLE1), 16: pack(INDEX)})
                m.step(dec(mod, [98, 178, 125, 65, 125, 192]))
                self.assertEqual(m.zmm[0], model(INDEX, TABLE1, INDEX, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(TABLE1), 29: pack(INDEX), 20: pack(TABLE2)})
                m.step(dec(mod, [98, 50, 21, 67, 125, 204]))
                self.assertEqual(m.zmm[9], model(INDEX, TABLE1, TABLE2, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<64)-1}, zmm={8: pack(TABLE1), 20: pack(INDEX), 29: pack(TABLE2)})
                m.step(dec(mod, [98, 18, 93, 197, 125, 197]))
                self.assertEqual(m.zmm[8], model(INDEX, TABLE1, TABLE2, (1<<64)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1<<64)-1}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, TABLE1[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, TABLE1[63])
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, TABLE2[0])
            self.assertEqual((m.zmm[2] >> 24) & 0xFF, TABLE2[63])
            self.assertEqual((m.zmm[2] >> 32) & 0xFF, TABLE1[0])
            self.assertEqual((m.zmm[2] >> 40) & 0xFF, TABLE2[63])
            self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, (1<<64)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210])); self.assertEqual(m.zmm[2], pack(TABLE1))
            m = machine(mod, k={2: 0}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 194, 125, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<63}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, (TABLE1 + TABLE2)[INDEX[63] & 127])
            self.assertEqual(m.zmm[2] & ((1<<504)-1), pack(TABLE1) & ((1<<504)-1))
if __name__ == "__main__": unittest.main()
