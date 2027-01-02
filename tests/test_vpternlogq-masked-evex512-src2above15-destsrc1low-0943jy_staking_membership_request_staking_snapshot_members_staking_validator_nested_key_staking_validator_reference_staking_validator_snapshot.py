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
D = [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0xFF00FF00FF00FF00, 0x0F0F0F0F0F0F0F0F, 0x8000000000000001, 0x1234567890ABCDEF]
S1 = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888]
S2 = [0xDEADBEEFCAFEBABE, 0x0102030405060708, 0x8080808080808080, 0x7F7F7F7F7F7F7F7F, 0x13579BDF2468ACE0, 0xF0E1D2C3B4A59687, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000]
DB = [0xA5A5A5A5A5A5A5A5 + i for i in range(8)]
def model(d, s1, s2, imm, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            v = 0
            for bit in range(64):
                idx = (((d[lane] >> bit) & 1) << 2) | (((s1[lane] >> bit) & 1) << 1) | ((s2[lane] >> bit) & 1)
                v |= ((imm >> idx) & 1) << bit
            out.append(v)
        elif z: out.append(0)
        else: out.append(d[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,229,74,37,209,150],2,('x',17),38450),([98,179,229,202,37,209,150],2,('x',17),38458),([98,19,253,207,37,255,255],15,('x',31),65295),([98,179,133,73,37,192,0],0,('x',16),241),([98,51,213,75,37,204,170],9,('x',20),43603),([98,19,141,205,37,197,85],8,('x',29),21997),([98,179,245,78,37,251,15],7,('x',19),3862),([98,179,173,76,37,221,240],3,('x',21),61604),([98,51,205,74,37,230,60],12,('x',22),15458),([98,179,237,73,37,201,195],1,('x',17),49953),([98,147,189,73,37,232,129],5,('x',24),33153),([98,51,197,79,37,208,126],10,('x',16),32375)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), b, 8, cc, 7))
                base = [98,179,229,74,37,209,150]
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,176),(1,183),(1,187),(2,101),(2,228),(2,230),(2,231),(2,225),(3,42),(3,10),(3,106),(3,90),(3,66),(3,72),(4,36),(4,38),(4,0),(5,145),(5,81),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
                    m.step(dec(mod, [98,179,229,74,37,209,150]))
                    self.assertEqual(m.zmm[2], model(D, S1, S2, 0x96, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(D, S1, S2, 0x96, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
                    m.step(dec(mod, [98,179,229,202,37,209,150]))
                    self.assertEqual(m.zmm[2], model(D, S1, S2, 0x96, mask, 1), hex(mask))
                for imm in [0x00, 0xFF, 0xF0, 0xCC, 0xAA, 0x55, 0x81, 0x7E, 0x01, 0x80]:
                    m = machine(mod, k={2: 0xA5}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
                    m.step(dec(mod, [98,179,229,74,37,209,imm]))
                    self.assertEqual(m.zmm[2], model(D, S1, S2, imm, 0xA5, 0), hex(imm))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(DB), 0: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98,19,253,207,37,255,255])); self.assertEqual(m.zmm[15], model(DB, S1, S2, 0xFF, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(D), 15: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98,179,133,73,37,192,0])); self.assertEqual(m.zmm[0], model(D, S1, S2, 0x00, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(DB), 5: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98,51,213,75,37,204,170])); self.assertEqual(m.zmm[9], model(DB, S1, S2, 0xAA, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(D), 14: pack(S1), 29: pack(S2)})
                m.step(dec(mod, [98,19,141,205,37,197,85])); self.assertEqual(m.zmm[8], model(D, S1, S2, 0x55, 0xFF, 1))
                m = machine(mod, k={2: 0xFF}, zmm={3: pack(S1), 17: pack(S2)})
                m.step(dec(mod, [98,179,229,74,37,217,150])); self.assertEqual(m.zmm[3], model(S1, S1, S2, 0x96, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,179,229,74,37,209,150]))
            self.assertEqual(m.zmm[2], pack([d ^ a ^ b for d, a, b in zip(D, S1, S2)]))
            for imm, expected in [(0xF0, pack(D)), (0xCC, pack(S1)), (0xAA, pack(S2)), (0x00, 0), (0xFF, (1 << 512) - 1)]:
                m = machine(mod, k={2: 0xFF}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
                m.step(dec(mod, [98,179,229,74,37,209,imm])); self.assertEqual(m.zmm[2], expected, hex(imm))
            m = machine(mod, k={2: 0}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,179,229,74,37,209,150])); self.assertEqual(m.zmm[2], pack(D))
            m = machine(mod, k={2: 0}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,179,229,202,37,209,150])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,179,229,74,37,209,150]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), D[7] ^ S1[7] ^ S2[7])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(D) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
