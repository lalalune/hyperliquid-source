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
SRC1 = [0xFF, 0x0F, 0x00, 0xAA, 0x55, 0x80, 0x01, 0x3C] * 8
SRC2 = [0x01, 0xF0, 0xFF, 0xAA, 0xAA, 0x7F, 0x02, 0xC3] * 8
def model(s1, s2, writemask):
    out = 0
    for lane in range(64):
        if (s1[lane] & s2[lane]) == 0 and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 64) - 1
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,102,75,38,209],2,('x',17),51),([98,178,126,73,38,200],1,('x',16),1),([98,146,6,79,38,255],7,('x',31),247),([98,178,86,77,38,220],3,('x',20),85),([98,146,14,77,38,237],5,('x',29),229),([98,178,118,78,38,227],4,('x',19),22),([98,178,78,74,38,246],6,('x',22),98),([98,178,46,74,38,213],2,('x',21),162),([98,178,70,79,38,200],1,('x',16),119),([98,178,6,73,38,248],7,('x',16),241),([98,178,102,75,38,217],3,('x',17),51)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmb", ("k", a), b, 64, cc, 6))
                base = [98,178,102,75,38,209]
                bad = []
                for idx, val in [(1,50),(1,242),(1,162),(1,177),(1,179),(1,176),(2,230),(2,98),(2,100),(2,101),(2,103),(3,203),(3,11),(3,27),(3,91),(3,83),(3,67),(3,72),(4,37),(4,39),(4,0),(5,145),(5,81),(5,17),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xFF, 0xFF00FF00FF00FF00, 0x3C3C3C3C3C3C3C3C]:
                    m = machine(mod, k={2: FULL, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,102,75,38,209]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,178,126,73,38,200])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL))
                m = machine(mod, k={7: 0xAAAAAAAAAAAAAAAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,146,6,79,38,255])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAAAAAAAAAAAAAAAA))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,178,86,77,38,220])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555555555555555))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,146,14,77,38,237])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0F0F0F0F0F0F0F0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,102,75,38,217])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0F0F0F0F0F0F0))
                m = machine(mod, k={2: 0x0FF00FF00FF00FF0}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,178,46,74,38,213])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0FF00FF00FF00FF0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={3: pack([0]*64), 17: pack([0xFF]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0xFF]*64), 17: pack([0xFF]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0x0F]*64), 17: pack([0xF0]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0x80]*64), 17: pack([0x80]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={3: pack([0]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], 0xAAAAAAAAAAAAAAAA)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={3: pack([0]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 63}, zmm={3: pack([0]*64), 17: pack([0]*64)})
            m.step(dec(mod, [98,178,102,75,38,209])); self.assertEqual(m.k[2], 1 << 63)
            self.assertEqual(model(SRC1, SRC2, FULL) & 0xFF, 0b11110110)
            self.assertEqual(model(SRC1, SRC2, FULL), int.from_bytes(bytes([0xF6]*8), "little"))
if __name__ == "__main__": unittest.main()
