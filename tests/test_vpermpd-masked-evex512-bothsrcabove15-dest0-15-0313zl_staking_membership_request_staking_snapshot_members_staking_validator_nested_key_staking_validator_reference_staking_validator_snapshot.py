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
class MaskedReg512BothSrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 67, 22, 210], 2, ('x', 18), 275, 6), ([98, 18, 133, 199, 22, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 22, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 69, 22, 204], 9, ('x', 20), 469, 6), ([98, 18, 189, 194, 22, 196], 8, ('x', 28), 394, 6), ([98, 178, 229, 70, 22, 254], 7, ('x', 22), 310, 6), ([98, 178, 157, 68, 22, 201], 1, ('x', 17), 452, 6), ([98, 18, 253, 193, 22, 247], 14, ('x', 31), 265, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermpd", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 67, 22, 210]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 186), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 64), (3, 75), (3, 83), (3, 3), (3, 35), (3, 99), (4, 23), (4, 118), (4, 0), (5, 146), (5, 18), (5, 82)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z, byte3 in [(0, 67), (1, 195)]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(SRC)})
                        m.step(dec(mod, [98, 178, 245, byte3, 22, 210]))
                        self.assertEqual(m.zmm[2], model(IDX, SRC, OLD, mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                # index and data same register zmm31, dest zmm15 {z}
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 133, 199, 22, 255]))
                self.assertEqual(m.zmm[15], model(SRC, SRC, OLD, 0xFF, 1))
                # dest zmm0, both sources zmm16
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(OLD), 16: pack(IDX)})
                m.step(dec(mod, [98, 178, 253, 65, 22, 192]))
                self.assertEqual(m.zmm[0], model(IDX, IDX, OLD, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # high index bits ignored: ...F8 -> 0, ...FF -> 7, 8 -> 0, 15 -> 7
            idx = [0xFFFFFFFFFFFFFFF8, 0xFFFFFFFFFFFFFFFF, 8, 15, 0x10, 0x19, 0xFFFFFFF2, 0xFFFFFFFD]
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(idx), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 67, 22, 210]))
            self.assertEqual(m.zmm[2], pack([SRC[0], SRC[7], SRC[0], SRC[7], SRC[0], SRC[1], SRC[2], SRC[5]]))
            # identity and reverse permutes
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(list(range(8))), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 67, 22, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(list(range(7, -1, -1))), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 67, 22, 210])); self.assertEqual(m.zmm[2], pack(list(reversed(SRC))))
            # broadcast one lane to all
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack([5] * 8), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 67, 22, 210])); self.assertEqual(m.zmm[2], pack([SRC[5]] * 8))
            # mask 0 merging keeps old dest, mask 0 {z} zeroes
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 67, 22, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 195, 22, 210])); self.assertEqual(m.zmm[2], 0)
            # only top lane written, rest merged
            m = machine(mod, k={3: 0x80}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 245, 67, 22, 210]))
            self.assertEqual(m.zmm[2], model(IDX, SRC, OLD, 0x80, 0))
            self.assertEqual(model(IDX, SRC, OLD, 0xFF, 0), pack([SRC[7], SRC[0], SRC[1], SRC[2], SRC[4], SRC[3], SRC[6], SRC[5]]))
if __name__ == "__main__": unittest.main()
