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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
SRC1 = [268435456, 268435457, 268435458, 268435459, 268435460, 268435461, 268435462, 268435463, 268435464, 268435465, 268435466, 268435467, 268435468, 268435469, 268435470, 268435471]
SRC2 = [536870912, 536870913, 536870914, 536870915, 536870916, 536870917, 536870918, 536870919, 536870920, 536870921, 536870922, 536870923, 536870924, 536870925, 536870926, 536870927]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        block, sub = lane // 4, lane % 4
        src = s1 if sub % 2 == 0 else s2
        val = src[block * 4 + sub // 2]
        if mask >> lane & 1: out.append(val)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 98, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 98, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 98, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 98, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 98, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 98, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 98, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 98, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 98, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 98, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 98, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 98, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckldq", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 98, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 99), (4, 97), (4, 108), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 66, 98, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 194, 98, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 199, 98, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 125, 65, 98, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 67, 98, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 197, 98, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 98, 210]))
            d = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(d[:4], [SRC1[0], SRC2[0], SRC1[1], SRC2[1]])
            self.assertEqual(d[4:8], [SRC1[4], SRC2[4], SRC1[5], SRC2[5]])
            self.assertEqual(d[12:], [SRC1[12], SRC2[12], SRC1[13], SRC2[13]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 98, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 194, 98, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
