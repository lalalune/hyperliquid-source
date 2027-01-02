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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
A = [0, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 1, 0x8000000000000000, 0x123456789ABCDEF0, 0xF0F0F0F0F0F0F0F0]
B = [0xFFFFFFFFFFFFFFFF, 0, 0x5555555555555555, 0x5555555555555555, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0x876543210FEDCBA9, 0x0F0F0F0F0F0F0F0F]
def model(a, b, mask):
    return sum((1 << i) for i in range(8) if mask >> i & 1 and not (a[i] & b[i]))
ALL = (1 << 8) - 1
BASE = [98, 242, 222, 67, 39, 211]
class MaskedReg512Src1HighSrc2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 222, 67, 39, 211],2,('x',3),323), ([98, 242, 254, 65, 39, 192],0,('x',0),257), ([98, 210, 134, 71, 39, 255],7,('x',15),503), ([98, 210, 182, 69, 39, 217],3,('x',9),405), ([98, 242, 246, 66, 39, 241],6,('x',1),274), ([98, 210, 158, 70, 39, 206],1,('x',14),454), ([98, 210, 206, 68, 39, 224],4,('x',8),356), ([98, 242, 142, 71, 39, 234],5,('x',2),487), ([98, 210, 254, 65, 39, 215],2,('x',15),257)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmq", ("k", a), b, 8, cc, 6))
                bad = []
                for idx, val in [(1,0x72),(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(1,0xF6),(2,0x5E),(2,0xDA),(2,0xDD),(2,0xDF),(2,0xDC),(3,0xC3),(3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x4B),(3,0x40),(4,0x26),(4,0x28),(5,0x93),(5,0x53),(5,0x13)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, ALL | (0xFF << 8)]:
                    m = machine(mod, k={3: mask, 2: (1 << 64) - 1}, zmm={20: pack64(A), 3: pack64(B)})
                    m.step(dec(mod, [98, 242, 222, 67, 39, 211]))
                    self.assertEqual(m.k[2], model(A, B, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: ALL}, zmm={31: pack64(A), 15: pack64(B)})
                m.step(dec(mod, [98, 210, 134, 71, 39, 255])); self.assertEqual(m.k[7], model(A, B, ALL))
                m = machine(mod, k={1: 0x55}, zmm={16: pack64(A), 0: pack64(B)})
                m.step(dec(mod, [98, 242, 254, 65, 39, 192])); self.assertEqual(m.k[0], model(A, B, 0x55))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(B), 9: pack64(A)})
                m.step(dec(mod, [98, 210, 182, 69, 39, 217])); self.assertEqual(m.k[3], model(B, A, 0xAA))
                # destination equal to writemask: read first
                m = machine(mod, k={3: ALL}, zmm={20: pack64(A), 3: pack64(B)})
                m.step(dec(mod, [98, 242, 222, 67, 39, 219])); self.assertEqual(m.k[3], model(A, B, ALL))
    def test_anchors(self):
        for mod in MODULES:
            self.assertEqual(model(A, B, ALL), 0x97)
            m = machine(mod, k={3: ALL, 2: (1 << 64) - 1}, zmm={20: pack64(A), 3: pack64(B)})
            m.step(dec(mod, [98, 242, 222, 67, 39, 211]))
            self.assertEqual(m.k[2], 0x97)
            self.assertEqual(m.k[2] >> 8, 0)
            m = machine(mod, k={3: 0, 2: (1 << 64) - 1}, zmm={20: pack64([0]*8), 3: pack64([0]*8)})
            m.step(dec(mod, [98, 242, 222, 67, 39, 211])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64([0]*8), 3: pack64([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98, 242, 222, 67, 39, 211])); self.assertEqual(m.k[2], 1 << 7)
            m = machine(mod, k={3: ALL}, zmm={20: pack64([1]*8), 3: pack64([2]*8)})
            m.step(dec(mod, [98, 242, 222, 67, 39, 211])); self.assertEqual(m.k[2], ALL)
            m = machine(mod, k={3: ALL}, zmm={20: pack64([1]*8), 3: pack64([1]*8)})
            m.step(dec(mod, [98, 242, 222, 67, 39, 211])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
