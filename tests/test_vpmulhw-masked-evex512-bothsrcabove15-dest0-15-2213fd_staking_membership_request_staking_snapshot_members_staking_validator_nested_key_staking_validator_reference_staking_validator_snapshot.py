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
SRC1 = [16384, 32768, 65535, 32767, 4660, 0, 1, 65534, 16385, 48879, 21845, 43690, 255, 65280, 4951, 32769, 32766, 49152, 10922, 54613, 256, 65279, 13107, 52428, 3855, 61680, 26505, 39030, 2, 65533, 20480, 40960]
SRC2 = [16384, 32768, 32767, 32768, 39612, 32767, 65535, 2, 65280, 4369, 13107, 52428, 257, 255, 9320, 32767, 32768, 49152, 16384, 16384, 256, 257, 21845, 43690, 3855, 61680, 17185, 4660, 65534, 3, 24576, 57344]
OLD = [61440, 61697, 61954, 62211, 62468, 62725, 62982, 63239, 63496, 63753, 64010, 64267, 64524, 64781, 65038, 65295, 16, 273, 530, 787, 1044, 1301, 1558, 1815, 2072, 2329, 2586, 2843, 3100, 3357, 3614, 3871]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            _a = src1[lane] - 0x10000 if src1[lane] & 0x8000 else src1[lane]
            _b = src2[lane] - 0x10000 if src2[lane] & 0x8000 else src2[lane]
            out.append(((_a * _b) >> 16) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 229, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 229, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 229, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 229, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 229, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 229, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 229, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 229, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 229, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 229, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 229, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 229, 208], 10, ('x', 16), 503, 6), ([98, 177, 245, 66, 229, 210], 2, ('x', 18), 274, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhw", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 229, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 228), (4, 230), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 8895354488, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 66, 229, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 194, 229, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 199, 229, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 65, 229, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 67, 229, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 32, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 197, 229, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFFFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 229, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x4000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, 0xC000)
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 229, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x1000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, 0xFFFF)
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, model(SRC1, SRC2, OLD, 0xFFFFFFFF, 0) >> 496)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 229, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 194, 229, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 229, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFFFFFF, 0))
if __name__ == "__main__": unittest.main()
