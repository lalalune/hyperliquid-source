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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC1 = [-2, 999, 3, -888, -2147483648, 777, 2147483647, -666]
SRC2 = [5, -111, -7, 222, -1, 333, 2, -444]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(4):
        if mask >> lane & 1: out.append((src1[2 * lane] * src2[2 * lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack64(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 34, 40, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 162, 40, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 167, 40, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 33, 40, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 35, 40, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 165, 40, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 38, 40, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 36, 40, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 34, 40, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 33, 40, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 33, 40, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 39, 40, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuldq", ("x", a), b, 32, cc, size))
                base = [98, 178, 245, 34, 40, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 39), (4, 41), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 15, 10, 5, 9, 3, 1048591, 6]:
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD) | (0xFF << 256), 17: pack32(SRC1), 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 34, 40, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 162, 40, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={15: pack64(OLD), 31: pack32(SRC1)})
                m.step(dec(mod, [98, 18, 133, 167, 40, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xF, 1))
                m = machine(mod, k={1: 0x5}, zmm={0: pack64(OLD), 16: pack32(SRC2)})
                m.step(dec(mod, [98, 178, 253, 33, 40, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, OLD, 0x5, 0))
                m = machine(mod, k={3: 0xA}, zmm={9: pack64(OLD), 29: pack32(SRC1), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 50, 149, 35, 40, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xA, 0))
                m = machine(mod, k={5: 0xF}, zmm={8: pack64(OLD), 20: pack32(SRC1), 29: pack32(SRC2)})
                m.step(dec(mod, [98, 18, 221, 165, 40, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xF}, zmm={2: pack64(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
            m.step(dec(mod, [98, 178, 245, 34, 40, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, (-10) & 0xFFFFFFFFFFFFFFFF)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, (-21) & 0xFFFFFFFFFFFFFFFF)
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, 2147483648)
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, 4294967294)
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
            m.step(dec(mod, [98, 178, 245, 34, 40, 210]))
            self.assertEqual(m.zmm[2], pack64(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
            m.step(dec(mod, [98, 178, 245, 162, 40, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xA}, zmm={2: pack64(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
            m.step(dec(mod, [98, 178, 245, 34, 40, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, (-21) & 0xFFFFFFFFFFFFFFFF)
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, 4294967294)
if __name__ == "__main__": unittest.main()
