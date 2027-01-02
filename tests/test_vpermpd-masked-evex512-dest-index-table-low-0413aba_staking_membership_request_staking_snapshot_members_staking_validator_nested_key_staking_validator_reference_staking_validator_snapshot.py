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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC = [4607182418800017408, 4611686018427387904, 4613937818241073152, 4616189618054758400, 4617315517961601024, 4618441417868443648, 4619567317775286272, 4620693217682128896]
IDX = [18446744073709551607, 0, 1311768467463790321, 10, 18446744073709551612, 3, 9223372036854775814, 5]
OLD = [13830554455654793216, 13830554455654793217, 13830554455654793218, 13830554455654793219, 13830554455654793220, 13830554455654793221, 13830554455654793222, 13830554455654793223]
def model(idx, src, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src[idx[lane] & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestIndexTableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 229, 74, 22, 209], 2, ('x', 1), 50), ([98, 242, 229, 202, 22, 209], 2, ('x', 1), 58), ([98, 82, 253, 207, 22, 255], 15, ('x', 15), 15), ([98, 242, 133, 73, 22, 192], 0, ('x', 0), 241), ([98, 82, 189, 75, 22, 202], 9, ('x', 10), 131), ([98, 82, 197, 205, 22, 193], 8, ('x', 9), 125), ([98, 242, 245, 78, 22, 251], 7, ('x', 3), 22), ([98, 242, 141, 76, 22, 221], 3, ('x', 5), 228), ([98, 114, 213, 74, 22, 230], 12, ('x', 6), 82), ([98, 242, 237, 73, 22, 201], 1, ('x', 1), 33), ([98, 210, 181, 73, 22, 232], 5, ('x', 8), 145), ([98, 114, 205, 79, 22, 208], 10, ('x', 0), 103)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermpd", ("x", a), b, 8, cc, 6))
                base = [98,242,229,74,22,209]
                bad = []
                for idx, val in [(1,178),(1,226),(1,243),(1,241),(1,250),(1,246),(2,101),(2,228),(2,230),(2,231),(2,225),(3,72),(3,90),(3,10),(3,42),(3,106),(3,66),(4,23),(4,150),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z, byte3 in [(0, 74), (1, 202)]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x01, 0x80]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(IDX), 1: pack(SRC)})
                        m.step(dec(mod, [98,242,229,byte3,22,209]))
                        self.assertEqual(m.zmm[2], model(IDX, SRC, OLD, mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                m = machine(mod, k={7: 0xff}, zmm={15: pack(OLD), 0: pack(IDX), 14: pack(SRC)})
                m.step(dec(mod, [98, 82, 253, 207, 22, 254])); self.assertEqual(m.zmm[15], model(IDX, SRC, OLD, 0xff, 1))
                m = machine(mod, k={1: 0xaa}, zmm={0: pack(OLD), 15: pack(IDX), 1: pack(SRC)})
                m.step(dec(mod, [98, 242, 133, 73, 22, 193])); self.assertEqual(m.zmm[0], model(IDX, SRC, OLD, 0xaa, 0))
                m = machine(mod, k={3: 0x55}, zmm={9: pack(OLD), 8: pack(IDX), 10: pack(SRC)})
                m.step(dec(mod, [98, 82, 189, 75, 22, 202])); self.assertEqual(m.zmm[9], model(IDX, SRC, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xff}, zmm={8: pack(OLD), 7: pack(IDX), 9: pack(SRC)})
                m.step(dec(mod, [98, 82, 197, 205, 22, 193])); self.assertEqual(m.zmm[8], model(IDX, SRC, OLD, 0xff, 1))
    def test_anchors(self):
        for mod in MODULES:
            idx = [0xFFFFFFFFFFFFFFF8, 0xFFFFFFFFFFFFFFFF, 8, 15, 0x10, 0x19, 0xFFFFFFF2, 0xFFFFFFFD]
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(idx), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,74,22,209]))
            self.assertEqual(m.zmm[2], pack([SRC[0], SRC[7], SRC[0], SRC[7], SRC[0], SRC[1], SRC[2], SRC[5]]))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(list(range(8))), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,74,22,209])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(list(range(7, -1, -1))), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,74,22,209])); self.assertEqual(m.zmm[2], pack(list(reversed(SRC))))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack([5] * 8), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,74,22,209])); self.assertEqual(m.zmm[2], pack([SRC[5]] * 8))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(IDX), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,74,22,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(IDX), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,202,22,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 3: pack(IDX), 1: pack(SRC)})
            m.step(dec(mod, [98,242,229,74,22,209])); self.assertEqual(m.zmm[2], model(IDX, SRC, OLD, 0x80, 0))
            self.assertEqual(model(IDX, SRC, OLD, 0xFF, 0), pack([SRC[7], SRC[0], SRC[1], SRC[2], SRC[4], SRC[3], SRC[6], SRC[5]]))
if __name__ == "__main__": unittest.main()
