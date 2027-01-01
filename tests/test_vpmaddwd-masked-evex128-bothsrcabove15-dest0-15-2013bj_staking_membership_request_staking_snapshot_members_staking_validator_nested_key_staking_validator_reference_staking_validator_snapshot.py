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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [-32768, 32767, -1, 2, -12345, 23456, 0, -32768]
SRC2 = [-32768, -32768, 32767, -3, 1111, -2222, 9999, -32768]
OLD = [3735879680, 3735879681, 3735879682, 3735879683]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(4):
        if mask >> lane & 1:
            out.append((src1[2*lane]*src2[2*lane] + src1[2*lane+1]*src2[2*lane+1]) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packd(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 2, 245, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 130, 245, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 135, 245, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 1, 245, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 3, 245, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 133, 245, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 6, 245, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 4, 245, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 2, 245, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 1, 245, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 1, 245, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 7, 245, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddwd", ("x", a), b, 16, cc, size))
                base = [98, 177, 117, 2, 245, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 244), (4, 246), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 15, 10, 5, 9, 3, 1048591, 6]:
                    m = machine(mod, k={2: mask}, zmm={2: packd(OLD) | (0xFF << 128), 17: packw(SRC1), 18: packw(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 2, 245, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packd(OLD), 17: packw(SRC1), 18: packw(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 130, 245, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={31: packw(SRC1)})
                m.step(dec(mod, [98, 17, 5, 135, 245, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, [0]*4, 0xF, 1))
                m = machine(mod, k={1: 0x5}, zmm={0: packd(OLD), 16: packw(SRC2)})
                m.step(dec(mod, [98, 177, 125, 1, 245, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, OLD, 0x5, 0))
                m = machine(mod, k={3: 0xA}, zmm={9: packd(OLD), 29: packw(SRC1), 20: packw(SRC2)})
                m.step(dec(mod, [98, 49, 21, 3, 245, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xA, 0))
                m = machine(mod, k={5: 0xF}, zmm={20: packw(SRC1), 29: packw(SRC2)})
                m.step(dec(mod, [98, 17, 93, 133, 245, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, [0]*4, 0xF, 1))
    def test_anchors(self):
        for mod in MODULES:
            # overflow: -32768*-32768 + -32768*-32768 wraps to 0x80000000
            neg = [-32768] * 8
            m = machine(mod, k={2: 0xF}, zmm={17: packw(neg), 18: packw(neg)})
            m.step(dec(mod, [98, 177, 117, 2, 245, 210]))
            self.assertEqual(m.zmm[2], packd([0x80000000] * 4))
            m = machine(mod, k={2: 0}, zmm={2: packd(OLD), 17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 2, 245, 210]))
            self.assertEqual(m.zmm[2], packd(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packd(OLD), 17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 130, 245, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xF}, zmm={17: packw(SRC1), 18: packw(SRC2)})
            m.step(dec(mod, [98, 177, 117, 2, 245, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, [0]*4, 0xF, 0))
            # simple: 2*3 + 4*5 = 26 in lane0, rest zero
            a = [2, 4] + [0]*6; b = [3, 5] + [0]*6
            m = machine(mod, k={2: 0xF}, zmm={17: packw(a), 18: packw(b)})
            m.step(dec(mod, [98, 177, 117, 2, 245, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 26)
if __name__ == "__main__": unittest.main()
