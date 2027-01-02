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
SRC1 = [0, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 1, 0x8000000000000000, 0x123456789ABCDEF0, 0xF0F0F0F0F0F0F0F0]
SRC2 = [0xFFFFFFFFFFFFFFFF, 0, 0x5555555555555555, 0x5555555555555555, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0x876543210FEDCBA9, 0x0F0F0F0F0F0F0F0F]
def model(s1, s2, writemask):
    out = 0
    for lane in range(8):
        if (s1[lane] & s2[lane]) != 0 and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 8) - 1
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,75,39,209],2,('x',17),51),([98,178,253,73,39,200],1,('x',16),1),([98,146,133,79,39,255],7,('x',31),247),([98,178,213,77,39,220],3,('x',20),85),([98,146,141,77,39,237],5,('x',29),229),([98,178,245,78,39,227],4,('x',19),22),([98,178,205,74,39,246],6,('x',22),98),([98,178,173,74,39,213],2,('x',21),162),([98,178,197,79,39,200],1,('x',16),119),([98,178,133,73,39,248],7,('x',16),241),([98,178,229,75,39,217],3,('x',17),51)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmq", ("k", a), b, 8, cc, 6))
                base = [98,178,229,75,39,209]
                bad = []
                for idx, val in [(1,242),(1,50),(1,162),(1,179),(1,177),(1,176),(1,186),(1,182),(2,101),(2,225),(2,231),(2,230),(2,228),(3,203),(3,11),(3,43),(3,107),(3,91),(3,67),(3,72),(4,38),(4,0),(5,81),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: 0xFFFF, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,229,75,39,209]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,178,253,73,39,200])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL))
                m = machine(mod, k={7: 0xAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,146,133,79,39,255])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAA))
                m = machine(mod, k={5: 0x55}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,178,213,77,39,220])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x55))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,146,141,77,39,237])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,229,75,39,217])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0))
                m = machine(mod, k={2: 0x3C}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,178,173,74,39,213])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x3C))
    def test_anchors(self):
        for mod in MODULES:
            self.assertEqual(model(SRC1, SRC2, FULL), 0x68)
            m = machine(mod, k={2: 0xFFFF, 3: FULL}, zmm={3: pack([0]*8), 17: pack([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0xFFFFFFFFFFFFFFFF]*8), 17: pack([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([1]*8), 17: pack([2]*8)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([1]*8), 17: pack([1]*8)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={2: 0xFFFF, 3: 0}, zmm={3: pack([0]*8), 17: pack([0]*8)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0xFFFF, 3: 1 << 7}, zmm={3: pack([0xFFFFFFFFFFFFFFFF]*8), 17: pack([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], 1 << 7)
            m = machine(mod, k={3: 0xAA}, zmm={3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,229,75,39,209])); self.assertEqual(m.k[2], 0x68 & 0xAA)
if __name__ == "__main__": unittest.main()
