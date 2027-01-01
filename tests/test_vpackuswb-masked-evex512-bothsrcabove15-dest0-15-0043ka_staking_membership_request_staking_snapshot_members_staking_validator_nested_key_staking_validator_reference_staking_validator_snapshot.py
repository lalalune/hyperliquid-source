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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [-32768, -1, 0, 1, 127, 128, 255, 256, 32767, -256, 42, -42, 1000, -1000, 254, 253, -32768, -1, 0, 1, 127, 128, 255, 256, 32767, -256, 42, -42, 1000, -1000, 254, 253]
SRC2 = [200, 193, 186, 179, 172, 165, 158, 151, 144, 137, 130, 123, 116, 109, 102, 95, 88, 81, 74, 67, 60, 53, 46, 39, 32, 25, 18, 11, 4, -3, -10, 300]
OLD = [(i * 3 + 7) & 0xFF for i in range(64)]
def sat(x): return 0 if x < 0 else 255 if x > 255 else x
def model(src1, src2, old, mask, z):
    packed = []
    for chunk in range(4):
        for src in (src1, src2):
            for i in range(8): packed.append(sat(src[chunk * 8 + i]))
    return packb([packed[lane] if mask >> lane & 1 else 0 if z else old[lane] for lane in range(64)])
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 103, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 103, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 103, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 103, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 103, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 103, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 103, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 103, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 103, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 103, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 103, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 103, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpackuswb", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 103, 210]
                bad = []
                for idx, val in [(1, 113), (1, 161), (1, 178), (1, 179), (1, 176), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 102), (4, 104), (4, 99), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 255, 0xFF00FF00FF00FF00, 0x123456789ABCDEF0]:
                    m = machine(mod, k={2: mask}, zmm={2: packb(OLD), 17: packw(SRC1), 18: packw(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 66, 103, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packb(OLD), 17: packw(SRC1), 18: packw(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 194, 103, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: packw(SRC1)})
                m.step(dec(mod, [98, 17, 5, 199, 103, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: packw(SRC2)})
                m.step(dec(mod, [98, 177, 125, 65, 103, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 64, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={29: packw(SRC1), 20: packw(SRC2)})
                m.step(dec(mod, [98, 49, 21, 67, 103, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 64, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={20: packw(SRC1), 29: packw(SRC2)})
                m.step(dec(mod, [98, 17, 93, 197, 103, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, (1 << 64) - 1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: packb(OLD), 17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 103, 210]))
            self.assertEqual([m.zmm[2] >> (8 * i) & 0xFF for i in range(16)], [0, 0, 0, 1, 127, 128, 255, 255, 200, 193, 186, 179, 172, 165, 158, 151])
            self.assertEqual(m.zmm[2] >> (8 * 16) & 0xFF, 255)
            self.assertEqual(m.zmm[2] >> (8 * 63) & 0xFF, 255)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1 << 64) - 1, 0))
            m = machine(mod, k={2: 0}, zmm={2: packb(OLD), 17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 103, 210])); self.assertEqual(m.zmm[2], packb(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packb(OLD), 17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 194, 103, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: packb(OLD), 17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 103, 210]))
            self.assertEqual(m.zmm[2] >> (8 * 63) & 0xFF, 255)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), packb(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
