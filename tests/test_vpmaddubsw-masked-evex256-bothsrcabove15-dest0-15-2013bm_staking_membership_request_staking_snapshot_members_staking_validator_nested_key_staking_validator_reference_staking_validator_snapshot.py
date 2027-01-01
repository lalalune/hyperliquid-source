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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [255, 255, 255, 255, 0, 10, 200, 100, 1, 2, 128, 64, 255, 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, 170, 180]
SRC2 = [128, 128, 127, 127, 255, 10, 200, 100, 3, 254, 255, 2, 127, 128, 246, 20, 30, 216, 50, 196, 70, 176, 90, 156, 110, 136, 130, 116, 150, 96, 170, 76]
OLD = [28672, 28673, 28674, 28675, 28676, 28677, 28678, 28679, 28680, 28681, 28682, 28683, 28684, 28685, 28686, 28687]
def s8(v): return v - 256 if v >= 128 else v
def model(src1, src2, mask, z, old):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            total = src1[2*lane]*s8(src2[2*lane]) + src1[2*lane+1]*s8(src2[2*lane+1])
            out.append(max(-32768, min(32767, total)) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 34, 4, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 162, 4, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 167, 4, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 33, 4, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 35, 4, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 165, 4, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 38, 4, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 36, 4, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 34, 4, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 33, 4, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 33, 4, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 39, 4, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddubsw", ("x", a), b, 32, cc, size))
                base = [98, 178, 117, 34, 4, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 5), (4, 100), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 3855, 1114111, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: packw(OLD) | (0xFF << 256), 17: packb(SRC1), 18: packb(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 34, 4, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 0, OLD), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, mask, 0, OLD) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packw(OLD), 17: packb(SRC1), 18: packb(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 162, 4, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 1, OLD), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: packw(OLD), 31: packb(SRC1)})
                m.step(dec(mod, [98, 18, 5, 167, 4, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, 0xFFFF, 1, OLD))
                m = machine(mod, k={1: 0x5555}, zmm={0: packw(OLD), 16: packb(SRC2)})
                m.step(dec(mod, [98, 178, 125, 33, 4, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, 0x5555, 0, OLD))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: packw(OLD), 29: packb(SRC1), 20: packb(SRC2)})
                m.step(dec(mod, [98, 50, 21, 35, 4, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, 0xAAAA, 0, OLD))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: packw(OLD), 20: packb(SRC1), 29: packb(SRC2)})
                m.step(dec(mod, [98, 18, 93, 165, 4, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, 0xFFFF, 1, OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: packw(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 34, 4, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x8000)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x7FFF)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, (0* -1 + 10*10) & 0xFFFF)
            m = machine(mod, k={2: 0}, zmm={2: packw(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 34, 4, 210]))
            self.assertEqual(m.zmm[2], packw(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packw(OLD), 17: packb(SRC1), 18: packb(SRC2)})
            m.step(dec(mod, [98, 178, 117, 162, 4, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
