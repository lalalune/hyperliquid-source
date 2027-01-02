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
SRC1 = [0, 1, 0xFFFF, 0xAAAA, 0x5555, 0x8000, 0x00FF, 0xFF00, 0x1234, 0x8001, 0x7FFF, 0x0001, 0xF0F0, 0x0F0F, 0x3333, 0xCCCC, 0, 0xFFFF, 0xAAAA, 0x5555, 0x0002, 0x4000, 0x00F0, 0x0F00, 0x8765, 0x1111, 0x2222, 0x4444, 0x8888, 0x9999, 0x6666, 0x5A5A]
SRC2 = [0, 0xFFFF, 0, 0x5555, 0xAAAA, 0x7FFF, 0xFF00, 0x00FF, 0x1234, 0x7FFE, 0x8000, 0xFFFE, 0x0F0F, 0xF0F0, 0xCCCC, 0x3333, 0xFFFF, 0xFFFF, 0xAAAA, 0x5555, 0xFFFD, 0xBFFF, 0xFF0F, 0xF0FF, 0x1111, 0xEEEE, 0xDDDD, 0xBBBB, 0x7777, 0x6666, 0x9999, 0xA5A5]
def model(s1, s2, writemask):
    out = 0
    for lane in range(32):
        if (s1[lane] & s2[lane]) != 0 and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 32) - 1
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,75,38,209],2,('x',17),51),([98,178,253,73,38,200],1,('x',16),1),([98,146,133,79,38,255],7,('x',31),247),([98,178,213,77,38,220],3,('x',20),85),([98,146,141,77,38,237],5,('x',29),229),([98,178,245,78,38,227],4,('x',19),22),([98,178,205,74,38,246],6,('x',22),98),([98,178,173,74,38,213],2,('x',21),162),([98,178,197,79,38,200],1,('x',16),119),([98,178,133,73,38,248],7,('x',16),241),([98,178,229,75,38,217],3,('x',17),51)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmw", ("k", a), b, 32, cc, 6))
                base = [98,178,229,75,38,209]
                bad = []
                for idx, val in [(1,50),(1,242),(1,162),(1,177),(1,179),(1,176),(1,186),(1,182),(2,101),(2,225),(2,228),(2,230),(2,227),(3,203),(3,43),(3,11),(3,107),(3,91),(3,67),(3,72),(4,37),(4,0),(4,32),(5,145),(5,81),(5,17),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0x66] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    m = machine(mod, k={2: FULL, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,229,75,38,209]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,178,253,73,38,200])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL))
                m = machine(mod, k={7: 0xAAAAAAAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,146,133,79,38,255])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAAAAAAAA))
                m = machine(mod, k={5: 0x55555555}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,178,213,77,38,220])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x55555555))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,146,141,77,38,237])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0F0F0F0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,229,75,38,217])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0F0F0))
                m = machine(mod, k={2: 0x0FF00FF0}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,178,173,74,38,213])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0FF00FF0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={3: pack([0]*32), 17: pack([0xFFFF]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0xFFFF]*32), 17: pack([0xFFFF]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0xAAAA]*32), 17: pack([0x5555]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0xAAAA]*32), 17: pack([0xAAAA]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: 0xAAAAAAAA}, zmm={3: pack([0xFFFF]*32), 17: pack([0xFFFF]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], 0xAAAAAAAA)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={3: pack([0]*32), 17: pack([0]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 31}, zmm={3: pack([0xFFFF]*32), 17: pack([0xFFFF]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], 1 << 31)
            # AND test is per word, not per bit: 0x0001 & 0xFFFE == 0 clears the bit
            m = machine(mod, k={3: FULL}, zmm={3: pack([0x0001]*32), 17: pack([0xFFFE]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0x0001]*32), 17: pack([0x0001]*32)})
            m.step(dec(mod, [98,178,229,75,38,209])); self.assertEqual(m.k[2], FULL)
            self.assertEqual(model(SRC1, SRC2, FULL) & 0xFF, 0b00000010)
if __name__ == "__main__": unittest.main()
