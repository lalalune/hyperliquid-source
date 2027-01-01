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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0, 1, 4503599627370495, 4503599627370496, 18446744073709551615, 18442240474082181125, 2, 2251799813685248]
SRC2 = [1, 4503599627370495, 2, 3, 12375891776014123015, 0, 4503599627370495, 4]
OLD = [10, 11529215046068469761, 11529215046068469762, 11529215046068469763, 18446744073709551615, 11529215046068469765, 11529215046068469766, 11529215046068469767]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            prod = ((src1[lane] & ((1 << 52) - 1)) * (src2[lane] & ((1 << 52) - 1))) & ((1 << 64) - 1)
            out.append((old[lane] + prod) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 180, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 180, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 180, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 180, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 67, 180, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 197, 180, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 180, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 180, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 180, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 180, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 65, 180, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 71, 180, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmadd52luq", ("x", a), b, 64, cc, size))
                base = [98, 178, 245, 66, 180, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 179), (4, 181), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 240, 60]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 66, 180, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 194, 180, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 133, 199, 180, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, [0] * 8, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 178, 253, 65, 180, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 8, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 149, 67, 180, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 8, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 221, 197, 180, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 180, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), OLD[0])
            self.assertEqual((m.zmm[2] >> 64) & ((1 << 64) - 1), (OLD[1] + ((SRC1[1] & ((1 << 52) - 1)) * (SRC2[1] & ((1 << 52) - 1)) & ((1 << 64) - 1))) & ((1 << 64) - 1))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 180, 210]))
            # lane 3: src1 high bits above 51 ignored (low52=0), so accumulator unchanged
            self.assertEqual((m.zmm[2] >> 192) & ((1 << 64) - 1), OLD[3])
            # lane 4: old=2^64-1 wraps modulo 2^64
            self.assertEqual((m.zmm[2] >> 256) & ((1 << 64) - 1), (OLD[4] + ((SRC1[4] & ((1 << 52) - 1)) * (SRC2[4] & ((1 << 52) - 1)) & ((1 << 64) - 1))) & ((1 << 64) - 1))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 180, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 194, 180, 210])); self.assertEqual(m.zmm[2], 0)
            # {z} with full mask still accumulates onto old dest
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 194, 180, 210])); self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFF, 0))
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 180, 210]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), (model(SRC1, SRC2, OLD, 0xFF, 0) >> 448) & ((1 << 64) - 1))
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
