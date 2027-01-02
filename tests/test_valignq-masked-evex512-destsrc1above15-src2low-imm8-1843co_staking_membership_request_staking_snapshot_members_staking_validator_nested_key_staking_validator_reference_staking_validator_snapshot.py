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
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0xA000000000000000 + i for i in range(8)]
SRC2 = [0xB000000000000000 + i for i in range(8)]
OLD = [0x0F0F0F0F0F0F0F00 + i for i in range(8)]
def model(s1, s2, old, mask, z, imm):
    concat = s2 + s1
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(concat[lane + (imm & 7)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)
FULL = 0xFF
class MaskedReg512DestSrc1Above15Src2LowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,227,213,67,3,228,3],20,('x',4),86067),([98,227,213,195,3,228,227],20,('x',4),89659),([98,227,253,65,3,192,0],16,('x',0),65537),([98,67,133,199,3,255,255],31,('x',15),131071),([98,195,181,66,3,201,5],17,('x',9),102482),([98,67,237,197,3,196,141],24,('x',12),75997),([98,227,149,70,3,223,7],19,('x',7),118902),([98,67,205,196,3,230,198],28,('x',14),93292),([98,227,141,65,3,250,1],23,('x',2),122897),([98,67,245,195,3,211,2],26,('x',11),69675),([98,67,165,71,3,240,6],30,('x',8),110695),([98,227,221,194,3,211,4],18,('x',3),81994)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("valignq", ("x", a), b, 8, cc, 7))
                base = [98,227,213,67,3,228,3]
                bad = []
                for idx, val in [(1,243),(1,163),(1,225),(1,226),(1,224),(2,85),(2,212),(2,214),(2,209),(3,64),(3,75),(3,3),(3,35),(3,99),(3,83),(4,0),(4,255),(4,4),(5,100),(5,12),(5,164)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [98,227,213,67,3,228,3]))
                    self.assertEqual(m.zmm[20], model(SRC1, SRC2, OLD, mask, 0, 3), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC1, SRC2, OLD, mask, 0, 3) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [98,227,213,195,3,228,227]))
                    self.assertEqual(m.zmm[20], model(SRC1, SRC2, OLD, mask, 1, 0xE3), hex(mask))
                m = machine(mod, k={7: FULL}, zmm={31: packq(OLD), 15: packq(SRC2)})
                m.step(dec(mod, [98,67,133,199,3,255,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, FULL, 1, 0xFF))
                m = machine(mod, k={1: 0x55}, zmm={16: packq(OLD), 0: packq(SRC2)})
                m.step(dec(mod, [98,227,253,65,3,192,0])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x55, 0, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: packq(OLD), 25: packq(SRC1), 9: packq(SRC2)})
                m.step(dec(mod, [98,195,181,66,3,201,5])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, 0xAA, 0, 5))
                m = machine(mod, k={5: FULL}, zmm={24: packq(OLD), 18: packq(SRC1), 12: packq(SRC2)})
                m.step(dec(mod, [98,67,237,197,3,196,141])); self.assertEqual(m.zmm[24], model(SRC1, SRC2, OLD, FULL, 1, 0x8D))
                # dest aliases src1: sources read before write (src1=zmm20 via vvvv)
                m = machine(mod, k={3: FULL}, zmm={20: packq(SRC1), 4: packq(SRC2)})
                m.step(dec(mod, [98,227,221,67,3,228,3])); self.assertEqual(m.zmm[20], model(SRC1, SRC2, SRC1, FULL, 0, 3))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,227,213,67,3,228,3]))
            self.assertEqual([(m.zmm[20] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)],
                             [SRC2[3], SRC2[4], SRC2[5], SRC2[6], SRC2[7], SRC1[0], SRC1[1], SRC1[2]])
            m = machine(mod, k={3: 0}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,227,213,67,3,228,3])); self.assertEqual(m.zmm[20], packq(OLD))
            m = machine(mod, k={3: 0}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,227,213,195,3,228,227])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={1: FULL}, zmm={16: packq(OLD), 0: packq(SRC2)})
            m.step(dec(mod, [98,227,253,65,3,192,0])); self.assertEqual(m.zmm[16], packq(SRC2))
            m = machine(mod, k={3: 1 << 7}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,227,213,67,3,228,3]))
            self.assertEqual((m.zmm[20] >> 448) & ((1 << 64) - 1), SRC1[2])
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), packq(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={3: 1}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,227,213,195,3,228,227]))
            self.assertEqual(m.zmm[20] & ((1 << 64) - 1), SRC2[3])
            self.assertEqual(m.zmm[20] >> 64, 0)
if __name__ == "__main__": unittest.main()
