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
SRC1 = [0, 255, 128, 127, 1, 254, 64, 192] * 8
SRC2 = [0, 128, 127, 128, 255, 1, 192, 64] * 8
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(64):
        a = s1[lane]
        b = s2[lane]
        bit = [a == b, a < b, a <= b, False, a != b, a >= b, a > b, True][imm]
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 64) - 1
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,101,75,62,209,0],2,('x',17),51),([98,179,125,73,62,200,1],1,('x',16),513),([98,147,5,79,62,255,7],7,('x',31),3831),([98,179,85,77,62,220,2],3,('x',20),1109),([98,147,13,77,62,237,3],5,('x',29),1765),([98,179,117,78,62,227,4],4,('x',19),2070),([98,179,77,74,62,246,5],6,('x',22),2658),([98,179,45,74,62,213,6],2,('x',21),3234),([98,179,69,79,62,200,7],1,('x',16),3703),([98,179,5,73,62,248,0],7,('x',16),241),([98,179,101,75,62,217,4],3,('x',17),2099)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpub", ("k", a), b, 64, cc, 7))
                base = [98,179,101,75,62,209,0]
                bad = []
                for idx, val in [(1,51),(1,243),(1,163),(1,178),(1,177),(1,176),(2,229),(2,97),(2,100),(2,102),(2,103),(3,203),(3,11),(3,43),(3,107),(3,91),(3,67),(3,72),(4,63),(4,31),(4,0),(5,145),(5,193),(5,81),(6,8),(6,255),(6,248)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(8):
                    for mask in [0, FULL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, FULL ^ 0xFF, 0x3C3C3C3C3C3C3C3C]:
                        m = machine(mod, k={2: FULL, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, [98,179,101,75,62,209,imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,179,125,73,62,200,1])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL, 1))
                m = machine(mod, k={7: 0xAAAAAAAAAAAAAAAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,147,5,79,62,255,7])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAAAAAAAAAAAAAAAA, 7))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,179,85,77,62,220,2])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555555555555555, 2))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,147,13,77,62,237,3])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL, 3))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0F0F0F0F0F0F0F0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,179,101,75,62,217,4])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0F0F0F0F0F0F0, 4))
                m = machine(mod, k={2: 0x0FF00FF00FF00FF0}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,179,45,74,62,213,6])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0FF00FF00FF00FF0, 6))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={3: pack([0]*64), 17: pack([255]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,1])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([255]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,1])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([128]*64), 17: pack([127]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,1])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([127]*64), 17: pack([128]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,1])); self.assertEqual(m.k[2], FULL)
            for imm, want in [(0,FULL),(2,FULL),(4,0),(5,FULL),(6,0)]:
                m = machine(mod, k={3: FULL}, zmm={3: pack([255]*64), 17: pack([255]*64)})
                m.step(dec(mod, [98,179,101,75,62,209,imm])); self.assertEqual(m.k[2], want, imm)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,3])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={3: pack([0]*64), 17: pack([255]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,7])); self.assertEqual(m.k[2], 0xAAAAAAAAAAAAAAAA)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={3: pack([0]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 63}, zmm={3: pack([0]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,179,101,75,62,209,7])); self.assertEqual(m.k[2], 1 << 63)
            self.assertEqual(model(SRC1, SRC2, FULL, 0) & 0xFF, 0b00000001)
            self.assertEqual(model(SRC1, SRC2, FULL, 1) & 0xFF, 0b01011000)
if __name__ == "__main__": unittest.main()
