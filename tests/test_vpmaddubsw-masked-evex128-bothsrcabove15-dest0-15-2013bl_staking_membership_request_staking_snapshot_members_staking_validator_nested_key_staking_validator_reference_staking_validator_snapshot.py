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
SRC1B = [255, 255, 255, 255, 2, 3, 0, 255, 10, 20, 30, 40, 50, 60, 70, 80]
SRC2B = [127, 127, 128, 128, 252, 5, 127, 255, 1, 255, 2, 254, 3, 253, 4, 252]
OLDW = [4369, 8738, 13107, 17476, 21845, 26214, 30583, 34952]
def model(s1b, s2b, oldw, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            total = 0
            for j in range(2):
                sv = s2b[2*lane+j] - 256 if s2b[2*lane+j] >= 128 else s2b[2*lane+j]
                total += s1b[2*lane+j] * sv
            out.append(max(-32768, min(32767, total)) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(oldw[lane])
    return packw(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 2, 4, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 130, 4, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 135, 4, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 1, 4, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 3, 4, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 133, 4, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 6, 4, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 4, 4, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 2, 4, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 1, 4, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 1, 4, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 7, 4, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddubsw", ("x", a), b, 16, cc, size))
                base = [98, 178, 117, 2, 4, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 100), (4, 5), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 1048831, 150]:
                    m = machine(mod, k={2: mask}, zmm={2: (0xFF << 128) | packw(OLDW), 17: packb(SRC1B), 18: packb(SRC2B)})
                    m.step(dec(mod, [98, 178, 117, 2, 4, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1B, SRC2B, OLDW, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1B, SRC2B, OLDW, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packw(OLDW), 17: packb(SRC1B), 18: packb(SRC2B)})
                    m.step(dec(mod, [98, 178, 117, 130, 4, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1B, SRC2B, OLDW, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: packw(OLDW), 31: packb(SRC1B)})
                m.step(dec(mod, [98, 18, 5, 135, 4, 255]))
                self.assertEqual(m.zmm[15], model(SRC1B, SRC1B, OLDW, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: packw(OLDW), 16: packb(SRC2B)})
                m.step(dec(mod, [98, 178, 125, 1, 4, 192]))
                self.assertEqual(m.zmm[0], model(SRC2B, SRC2B, OLDW, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: packw(OLDW), 29: packb(SRC1B), 20: packb(SRC2B)})
                m.step(dec(mod, [98, 50, 21, 3, 4, 204]))
                self.assertEqual(m.zmm[9], model(SRC1B, SRC2B, OLDW, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: packw(OLDW), 20: packb(SRC1B), 29: packb(SRC2B)})
                m.step(dec(mod, [98, 18, 93, 133, 4, 197]))
                self.assertEqual(m.zmm[8], model(SRC1B, SRC2B, OLDW, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: packw(OLDW), 17: packb(SRC1B), 18: packb(SRC2B)})
            m.step(dec(mod, [98, 178, 117, 2, 4, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x7FFF)  # 255*127+255*127 saturates high
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x8000)  # 255*-128+255*-128 saturates low
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, 7)  # 2*-4+3*5
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, 0xFF01)  # 0*127+255*-1 = -255
            m = machine(mod, k={2: 0}, zmm={2: (0xFF << 128) | packw(OLDW), 17: packb(SRC1B), 18: packb(SRC2B)})
            m.step(dec(mod, [98, 178, 117, 2, 4, 210]))
            self.assertEqual(m.zmm[2], packw(OLDW))  # merging keeps old dest, upper zeroed
            m = machine(mod, k={2: 0}, zmm={2: packw(OLDW), 17: packb(SRC1B), 18: packb(SRC2B)})
            m.step(dec(mod, [98, 178, 117, 130, 4, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x0F}, zmm={2: packw(OLDW), 17: packb([255]*16), 18: packb([127]*16)})
            m.step(dec(mod, [98, 178, 117, 2, 4, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x7FFF)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFF, OLDW[4])
if __name__ == "__main__": unittest.main()
