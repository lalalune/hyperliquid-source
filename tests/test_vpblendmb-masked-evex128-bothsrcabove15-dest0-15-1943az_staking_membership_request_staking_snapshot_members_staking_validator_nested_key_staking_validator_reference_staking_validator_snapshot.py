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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
SRC2 = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175]
def model(src1, src2, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(src2[lane])
        elif z: out.append(0)
        else: out.append(src1[lane])
    return pack(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 2, 102, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 130, 102, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 135, 102, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 1, 102, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 3, 102, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 133, 102, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 6, 102, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 4, 102, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 2, 102, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 1, 102, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 1, 102, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 7, 102, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmb", ("x", a), b, 16, cc, size))
                base = [98, 178, 117, 2, 102, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 101), (4, 100), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 1114111, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: (0xFF << 128), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 2, 102, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 130, 102, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 135, 102, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, 0xF, 1))
                m = machine(mod, k={1: 0x5}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 178, 125, 1, 102, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, 0x5, 0))
                m = machine(mod, k={3: 0xA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 3, 102, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, 0xA, 0))
                m = machine(mod, k={5: 0xF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 93, 133, 102, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, 0xF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 2, 102, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, SRC1[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, SRC2[1])
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, SRC1[2])
            self.assertEqual((m.zmm[2] >> 120) & 0xFF, SRC2[15])
            m = machine(mod, k={2: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 2, 102, 210]))
            self.assertEqual(m.zmm[2], pack(SRC1))
            m = machine(mod, k={2: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 130, 102, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 2, 102, 210]))
            self.assertEqual(m.zmm[2], pack(SRC2))
if __name__ == "__main__": unittest.main()
