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
SRC1 = [32767, 65535, 20130, 60633, 35600, 10567, 51070, 26037, 32767, 65535, 16474, 56977, 31944, 6911, 47414, 22381, 32767, 65535, 12818, 53321, 28288, 3255, 43758, 18725, 32767, 65535, 9162, 49665, 24632, 65135, 40102, 15069]
SRC2 = [32768, 1, 44801, 710, 22155, 43600, 65045, 20954, 32768, 1, 19753, 41198, 62643, 18552, 39997, 61442, 32768, 1, 60241, 16150, 37595, 59040, 14949, 36394, 32768, 1, 35193, 56638, 12547, 33992, 55437, 11346]
OLD = [40960, 41217, 41474, 41731, 41988, 42245, 42502, 42759, 43016, 43273, 43530, 43787, 44044, 44301, 44558, 44815, 45072, 45329, 45586, 45843, 46100, 46357, 46614, 46871, 47128, 47385, 47642, 47899, 48156, 48413, 48670, 48927]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            out.append(max(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 62, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 62, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 62, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 62, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 62, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 62, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 62, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 62, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 62, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 62, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 62, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 62, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxuw", ("x", a), b, 32, cc, size))
                base = [98, 178, 117, 66, 62, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 59), (4, 61), (4, 63), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 255, 4278255360, 19088743]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 66, 62, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 194, 62, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<32)-1}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 199, 62, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1<<32)-1, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 178, 125, 65, 62, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 67, 62, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 32, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<32)-1}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 93, 197, 62, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, (1<<32)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 62, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFFF)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            m = machine(mod, k={2: (1<<32)-1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 62, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x8000)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFFF)
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, max(SRC1[31], SRC2[31]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1<<32)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 62, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 62, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<31}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 62, 210]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, max(SRC1[31], SRC2[31]))
            self.assertEqual(m.zmm[2] & ((1<<496)-1), pack(OLD) & ((1<<496)-1))
if __name__ == "__main__": unittest.main()
