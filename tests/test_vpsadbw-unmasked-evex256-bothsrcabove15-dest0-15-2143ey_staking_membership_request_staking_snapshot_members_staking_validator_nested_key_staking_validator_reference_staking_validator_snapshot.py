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
def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134]; SRC2 = [200, 35, 126, 217, 52, 143, 234, 69, 160, 251, 86, 177, 12, 103, 194, 29, 120, 211, 46, 137, 228, 63, 154, 245, 80, 171, 6, 97, 188, 23, 114, 205]
def model(a, b):
    out = 0
    for q in range(4):
        out |= sum(abs(a[8*q+i]-b[8*q+i]) for i in range(8)) << (64*q)
    return out
class UnmaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 32, 246, 210], 2, ('x', 18), 17, 6), ([98, 17, 5, 32, 246, 255], 15, ('x', 31), 31, 6), ([98, 177, 125, 32, 246, 192], 0, ('x', 16), 16, 6), ([98, 49, 93, 32, 246, 205], 9, ('x', 21), 20, 6), ([98, 17, 21, 32, 246, 192], 8, ('x', 24), 29, 6), ([98, 177, 101, 32, 246, 255], 7, ('x', 23), 19, 6), ([98, 145, 85, 32, 246, 222], 3, ('x', 30), 21, 6), ([98, 49, 77, 32, 246, 225], 12, ('x', 17), 22, 6), ([98, 145, 117, 32, 246, 201], 1, ('x', 25), 17, 6), ([98, 145, 61, 32, 246, 234], 5, ('x', 26), 24, 6), ([98, 17, 125, 32, 246, 211], 10, ('x', 27), 16, 6), ([98, 49, 29, 32, 246, 243], 14, ('x', 19), 28, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsadbw", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 32, 246, 210]; bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 0), (3, 64), (3, 96), (3, 160), (3, 48), (3, 40), (3, 34), (4, 247), (4, 245), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={2: (1<<300)-1, 17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98, 177, 117, 32, 246, 210]))
                self.assertEqual(m.zmm[2], model(SRC1, SRC2))
                self.assertEqual(m.xmm[2], model(SRC1, SRC2) & ((1 << 128) - 1))
                m = machine(mod, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 32, 246, 255])); self.assertEqual(m.zmm[15], 0)
                m = machine(mod, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 32, 246, 192])); self.assertEqual(m.zmm[0], 0)
                m = machine(mod, zmm={20: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98, 49, 93, 32, 246, 205])); self.assertEqual(m.zmm[9], model(SRC1, SRC2))
                m = machine(mod, zmm={29: pack(SRC2), 24: pack(SRC1)})
                m.step(dec(mod, [98, 17, 21, 32, 246, 192])); self.assertEqual(m.zmm[8], model(SRC2, SRC1))
    def test_anchors(self):
        for mod in MODULES:
            # all-zero src1 vs all-0xFF src2: 8*255=2040 per qword low16, rest zero
            m = machine(mod, zmm={2: (1<<512)-1, 17: 0, 18: (1<<256)-1})
            m.step(dec(mod, [98, 177, 117, 32, 246, 210]))
            self.assertEqual(m.zmm[2], sum(2040 << (64*q) for q in range(4)))
            # single differing byte in qword 2 only
            m = machine(mod, zmm={17: 0, 18: 7 << (8*19)})
            m.step(dec(mod, [98, 177, 117, 32, 246, 210]))
            self.assertEqual(m.zmm[2], 7 << 128)
            # identical sources give zero; bits above 256 cleared
            m = machine(mod, zmm={2: (1<<512)-1, 17: pack(SRC1), 18: pack(SRC1)})
            m.step(dec(mod, [98, 177, 117, 32, 246, 210])); self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
