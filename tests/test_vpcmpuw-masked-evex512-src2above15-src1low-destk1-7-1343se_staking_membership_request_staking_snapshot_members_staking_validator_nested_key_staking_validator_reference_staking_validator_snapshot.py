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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [0x8000, 0x7FFF, 0xFFFF, 0, 0x8001, 1, 0xFFFE, 0x4000, 0x8000, 0x7FFF, 0xFFFF, 0, 0x8001, 1, 0xFFFE, 0x4000, 0, 0xFFFF, 0x8000, 0x7FFF, 2, 0xFFFD, 0x1234, 0xABCD, 0x00FF, 0xFF00, 0x5555, 0xAAAA, 0x0001, 0xFFFE, 0x8000, 0x7FFF]
SRC2 = [0x8000, 0x8000, 0x7FFF, 0xFFFF, 0, 0xFFFF, 0x8000, 0xC000, 0x8000, 0x8000, 0x7FFF, 0xFFFF, 0, 0xFFFF, 0x8000, 0xC000, 0xFFFF, 0, 0x7FFF, 0x8000, 1, 0xFFFE, 0x1234, 0xABCE, 0xFF00, 0x00FF, 0xAAAA, 0x5555, 0, 0xFFFF, 0x8001, 0x8000]
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(32):
        a = s1[lane]; b = s2[lane]
        bit = [a == b, a < b, a <= b, False, a != b, a >= b, a > b, True][imm]
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 32) - 1
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,229,75,62,209,0],2,('x',17),51),([98,179,253,73,62,200,1],1,('x',16),513),([98,147,133,79,62,255,7],7,('x',31),3831),([98,179,213,77,62,220,2],3,('x',20),1109),([98,147,141,77,62,237,3],5,('x',29),1765),([98,179,245,78,62,227,4],4,('x',19),2070),([98,179,205,74,62,246,5],6,('x',22),2658),([98,179,173,74,62,213,6],2,('x',21),3234),([98,179,197,79,62,200,7],1,('x',16),3703),([98,179,133,73,62,248,0],7,('x',16),241),([98,179,229,75,62,217,4],3,('x',17),2099)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpuw", ("k", a), b, 32, cc, 7))
                base = [98,179,229,75,62,209,0]
                bad = []
                for idx, val in [(1,51),(1,243),(1,163),(1,178),(1,177),(1,176),(2,101),(2,225),(2,228),(2,230),(2,231),(3,203),(3,11),(3,43),(3,107),(3,91),(3,67),(3,72),(4,31),(4,30),(4,0),(4,63),(5,145),(5,193),(5,81),(6,8),(6,255),(6,248)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(8):
                    for mask in [0, FULL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={2: FULL, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, [98,179,229,75,62,209,imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,179,253,73,62,200,1])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL, 1))
                m = machine(mod, k={7: 0xAAAAAAAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,147,133,79,62,255,7])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAAAAAAAA, 7))
                m = machine(mod, k={5: 0x55555555}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,179,213,77,62,220,2])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x55555555, 2))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,147,141,77,62,237,3])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL, 3))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0F0F0F0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,179,229,75,62,217,4])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0F0F0, 4))
                m = machine(mod, k={2: 0x0FF00FF0}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,179,173,74,62,213,6])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0FF00FF0, 6))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={3: pack([0]*32), 17: pack([0xFFFF]*32)})
            m.step(dec(mod, [98,179,229,75,62,209,1])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0xFFFF]*32), 17: pack([0]*32)})
            m.step(dec(mod, [98,179,229,75,62,209,1])); self.assertEqual(m.k[2], 0)
            for imm, want in [(0,FULL),(2,FULL),(4,0),(5,FULL),(6,0)]:
                m = machine(mod, k={3: FULL}, zmm={3: pack([0xFFFF]*32), 17: pack([0xFFFF]*32)})
                m.step(dec(mod, [98,179,229,75,62,209,imm])); self.assertEqual(m.k[2], want, imm)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0]*32), 17: pack([0]*32)})
            m.step(dec(mod, [98,179,229,75,62,209,3])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAAAAAAAA}, zmm={3: pack([0]*32), 17: pack([0xFFFF]*32)})
            m.step(dec(mod, [98,179,229,75,62,209,7])); self.assertEqual(m.k[2], 0xAAAAAAAA)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={3: pack([0]*32), 17: pack([0]*32)})
            m.step(dec(mod, [98,179,229,75,62,209,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 31}, zmm={3: pack([0]*32), 17: pack([0]*32)})
            m.step(dec(mod, [98,179,229,75,62,209,7])); self.assertEqual(m.k[2], 1 << 31)
            self.assertEqual(model(SRC1, SRC2, FULL, 0) & 0xFF, 0b00000001)
            self.assertEqual(model(SRC1, SRC2, FULL, 1) & 0xFF, 0b10101010)
if __name__ == "__main__": unittest.main()
