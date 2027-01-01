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
SRC1 = [16045690983244890111, 1229782942255939582, 2459565878069428224, 3689348813882982400, 4919131756138856447, 6148914690110281336, 7378697629913317377, 8608480565726806018]
SRC2 = [11068046441648750594, 12297829379609722883, 13527612319718178816, 14757395255531732992, 15987178197787607039, 17216961135748579326, 18446744071562067967, 4294967293]
OLD = [17293822569102704640, 17366162741940781313, 17438502914778857986, 17510843087616934659, 17583183260455011332, 17655523433293088005, 17727863606131164678, 17800203778969241351]
def s32(v):
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append((s32(src1[lane]) * s32(src2[lane])) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 40, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 40, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 40, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 40, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 67, 40, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 197, 40, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 40, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 40, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 40, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 40, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 65, 40, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 71, 40, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuldq", ("x", a), b, 64, cc, size))
                base = [98, 178, 245, 66, 40, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 39), (4, 41), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 1099511628031, 165]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 66, 40, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 194, 40, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 133, 199, 40, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 178, 253, 65, 40, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 8, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 149, 67, 40, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 8, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 221, 197, 40, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 40, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), OLD[0])
            # lane1: (-2) * 3 = -6, high dwords ignored
            self.assertEqual((m.zmm[2] >> 64) & ((1 << 64) - 1), (1 << 64) - 6)
            self.assertEqual((m.zmm[2] >> 128) & ((1 << 64) - 1), OLD[2])
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 40, 210]))
            # lane2: INT32_MIN * INT32_MIN = 2^62; lane3: 65536*65536 = 2^32
            self.assertEqual((m.zmm[2] >> 128) & ((1 << 64) - 1), 1 << 62)
            self.assertEqual((m.zmm[2] >> 192) & ((1 << 64) - 1), 1 << 32)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 40, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 194, 40, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
