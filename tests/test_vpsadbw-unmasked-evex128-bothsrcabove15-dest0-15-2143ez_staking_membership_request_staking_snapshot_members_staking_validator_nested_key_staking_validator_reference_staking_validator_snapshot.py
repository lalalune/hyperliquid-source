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
def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [0, 255, 16, 128, 127, 1, 254, 85, 170, 32, 48, 255, 0, 100, 200, 9]
SRC2 = [255, 0, 16, 0, 255, 1, 2, 85, 85, 255, 0, 15, 240, 100, 0, 144]
def model(a, b):
    return sum(abs(a[i] - b[i]) for i in range(8)) | (sum(abs(a[i] - b[i]) for i in range(8, 16)) << 64)
class UnmaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 0, 246, 210], 2, ('x', 18), 17, 6), ([98, 177, 245, 0, 246, 210], 2, ('x', 18), 17, 6), ([98, 17, 5, 0, 246, 255], 15, ('x', 31), 31, 6), ([98, 177, 125, 0, 246, 192], 0, ('x', 16), 16, 6), ([98, 49, 21, 0, 246, 204], 9, ('x', 20), 29, 6), ([98, 17, 93, 0, 246, 197], 8, ('x', 29), 20, 6), ([98, 177, 29, 0, 246, 251], 7, ('x', 19), 28, 6), ([98, 177, 13, 0, 246, 221], 3, ('x', 21), 30, 6), ([98, 49, 101, 0, 246, 230], 12, ('x', 22), 19, 6), ([98, 177, 117, 0, 246, 201], 1, ('x', 17), 17, 6), ([98, 145, 61, 0, 246, 232], 5, ('x', 24), 24, 6), ([98, 49, 5, 0, 246, 208], 10, ('x', 16), 31, 6), ([98, 145, 69, 0, 246, 227], 4, ('x', 27), 23, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsadbw", ("x", a), b, 16, cc, size))
                base = [98, 177, 117, 0, 246, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 113), (2, 116), (2, 118), (2, 119), (3, 32), (3, 64), (3, 96), (3, 128), (3, 16), (3, 8), (3, 1), (3, 7), (4, 247), (4, 227), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={2: (0xFF << 128) | 0x1234, 17: packb(SRC1), 18: packb(SRC2)})
                m.step(dec(mod, [98, 177, 117, 0, 246, 210]))
                self.assertEqual(m.zmm[2], model(SRC1, SRC2))
                self.assertEqual(m.xmm[2], model(SRC1, SRC2))
                m = machine(mod, zmm={15: 0xFF << 200, 31: packb(SRC1)})
                m.step(dec(mod, [98, 17, 5, 0, 246, 255]))
                self.assertEqual(m.zmm[15], 0)
                m = machine(mod, zmm={16: packb(SRC2)})
                m.step(dec(mod, [98, 177, 125, 0, 246, 192]))
                self.assertEqual(m.zmm[0], 0)
                m = machine(mod, zmm={29: packb(SRC1), 20: packb(SRC2)})
                m.step(dec(mod, [98, 49, 21, 0, 246, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2))
                m = machine(mod, zmm={20: packb(SRC1), 29: packb(SRC2)})
                m.step(dec(mod, [98, 17, 93, 0, 246, 197]))
                self.assertEqual(m.zmm[8], model(SRC2, SRC1))
                self.assertEqual(model(SRC1, SRC2), model(SRC2, SRC1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, zmm={17: packb([0xFF] * 16), 18: 0})
            m.step(dec(mod, [98, 177, 117, 0, 246, 210]))
            self.assertEqual(m.zmm[2], 0x7F8 | (0x7F8 << 64))
            m = machine(mod, zmm={17: packb([0xFF] + [0] * 15), 18: 0})
            m.step(dec(mod, [98, 177, 117, 0, 246, 210]))
            self.assertEqual(m.zmm[2], 0xFF)
            m = machine(mod, zmm={17: packb([0] * 8 + [0xFF] + [0] * 7), 18: 0})
            m.step(dec(mod, [98, 177, 117, 0, 246, 210]))
            self.assertEqual(m.zmm[2], 0xFF << 64)
            m = machine(mod, zmm={2: (1 << 512) - 1, 17: packb(SRC1), 18: packb(SRC1)})
            m.step(dec(mod, [98, 177, 117, 0, 246, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
