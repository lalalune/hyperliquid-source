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
SRC1 = [65535, 32768, 4660, 1, 43981, 32767, 256, 65280, 255, 65534, 16384, 39612, 8738, 61680, 3855, 4951]
SRC2 = [65535, 32768, 17185, 65535, 4369, 2, 256, 255, 65280, 3, 32768, 57072, 13107, 3855, 61680, 9320]
OLD = [4368, 4369, 4370, 4371, 4372, 4373, 4374, 4375, 4376, 4377, 4378, 4379, 4380, 4381, 4382, 4383]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((src1[lane] * src2[lane] >> 16) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 228, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 228, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 228, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 228, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 228, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 228, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 228, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 228, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 228, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 228, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 228, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 228, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhuw", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 228, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 227), (4, 229), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: (0xFF << 256) | pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 34, 228, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 162, 228, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 167, 228, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 33, 228, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 35, 228, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 165, 228, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 228, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, (SRC1[1] * SRC2[1] >> 16) & 0xFFFF)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, (SRC1[3] * SRC2[3] >> 16) & 0xFFFF)
            self.assertEqual((m.zmm[2] >> 224) & 0xFFFF, OLD[14])
            self.assertEqual((m.zmm[2] >> 240) & 0xFFFF, (SRC1[15] * SRC2[15] >> 16) & 0xFFFF)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 228, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 162, 228, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 228, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFF, 0))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0xFFFE)
if __name__ == "__main__": unittest.main()
