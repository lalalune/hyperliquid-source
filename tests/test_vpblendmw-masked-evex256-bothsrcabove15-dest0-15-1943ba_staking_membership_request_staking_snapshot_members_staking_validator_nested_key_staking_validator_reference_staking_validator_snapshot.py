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
OLD = [53248, 53249, 53250, 53251, 53252, 53253, 53254, 53255, 53256, 53257, 53258, 53259, 53260, 53261, 53262, 53263]
SRC1 = [40960, 41233, 41506, 41779, 42052, 42325, 42598, 42871, 43144, 43417, 43690, 43963, 44236, 44509, 44782, 45055]
SRC2 = [45056, 45313, 45570, 45827, 46084, 46341, 46598, 46855, 47112, 47369, 47626, 47883, 48140, 48397, 48654, 48911]
def model(src1, src2, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(src2[lane])
        elif z: out.append(0)
        else: out.append(src1[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 34, 102, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 162, 102, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 167, 102, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 33, 102, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 35, 102, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 165, 102, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 38, 102, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 36, 102, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 34, 102, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 33, 102, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 33, 102, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 39, 102, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmw", ("x", a), b, 16, cc, size))
                base = [98, 178, 245, 34, 102, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 101), (4, 100), (4, 0), (4, 141), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214, 1, 32768]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 34, 102, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 162, 102, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 133, 167, 102, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC33C}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 253, 33, 102, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, 0xC33C, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 149, 35, 102, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 221, 165, 102, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 34, 102, 210]))
            self.assertEqual(m.zmm[2], pack(SRC1))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 162, 102, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 34, 102, 210]))
            self.assertEqual(m.zmm[2], pack(SRC2))
            m = machine(mod, k={2: 0x01}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 34, 102, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, SRC2[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, SRC1[1])
if __name__ == "__main__": unittest.main()
