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
SRC1 = [0xA0A0A0A0A0A0A0A0, 0x1111111111111111, 0xA2A2A2A2A2A2A2A2, 0x3333333333333333, 0xA4A4A4A4A4A4A4A4, 0x5555555555555555, 0xA6A6A6A6A6A6A6A6, 0x7777777777777777]
SRC2 = [0xB0B0B0B0B0B0B0B0, 0x2222222222222222, 0xB2B2B2B2B2B2B2B2, 0x4444444444444444, 0xB4B4B4B4B4B4B4B4, 0x6666666666666666, 0xB6B6B6B6B6B6B6B6, 0x8888888888888888]
OLD = [0x0F0F0F0F0F0F0F00 + i for i in range(8)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(s1[lane + 1] if lane % 2 == 0 else s2[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)
FULL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,213,67,109,228],20,('x',4),339),([98,225,213,195,109,228],20,('x',4),347),([98,225,253,65,109,192],16,('x',0),257),([98,65,133,199,109,255],31,('x',15),511),([98,193,181,66,109,201],17,('x',9),402),([98,65,237,197,109,196],24,('x',12),301),([98,225,149,70,109,223],19,('x',7),470),([98,65,205,196,109,230],28,('x',14),364),([98,225,141,65,109,250],23,('x',2),481),([98,65,245,195,109,211],26,('x',11),283),([98,65,165,71,109,240],30,('x',8),439),([98,225,221,194,109,211],18,('x',3),330)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhqdq", ("x", a), b, 8, cc, 6))
                base = [98,225,213,67,109,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,227),(1,224),(1,226),(1,233),(2,85),(2,209),(2,212),(2,214),(2,215),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,0),(4,255),(5,100),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [98,225,213,67,109,228]))
                    self.assertEqual(m.zmm[20], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [98,225,213,195,109,228]))
                    self.assertEqual(m.zmm[20], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: FULL}, zmm={31: packq(OLD), 15: packq(SRC2)})
                m.step(dec(mod, [98,65,133,199,109,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, FULL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: packq(OLD), 0: packq(SRC2)})
                m.step(dec(mod, [98,225,253,65,109,192])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x55, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: packq(OLD), 25: packq(SRC1), 9: packq(SRC2)})
                m.step(dec(mod, [98,193,181,66,109,201])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: FULL}, zmm={24: packq(OLD), 18: packq(SRC1), 12: packq(SRC2)})
                m.step(dec(mod, [98,65,237,197,109,196])); self.assertEqual(m.zmm[24], model(SRC1, SRC2, OLD, FULL, 1))
                # dest aliases src1: sources read before write
                m = machine(mod, k={3: FULL}, zmm={20: packq(SRC1), 4: packq(SRC2)})
                m.step(dec(mod, [98,225,221,67,109,228])); self.assertEqual(m.zmm[20], model(SRC1, SRC2, SRC1, FULL, 0))
                m = machine(mod, k={3: 0xAA}, zmm={20: packq(SRC1), 4: packq(SRC2)})
                m.step(dec(mod, [98,225,221,67,109,228])); self.assertEqual(m.zmm[20], model(SRC1, SRC2, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,225,213,67,109,228]))
            self.assertEqual([(m.zmm[20] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)],
                             [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444,
                              0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888])
            m = machine(mod, k={3: 0}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,225,213,67,109,228])); self.assertEqual(m.zmm[20], packq(OLD))
            m = machine(mod, k={3: 0}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,225,213,195,109,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,225,213,67,109,228]))
            self.assertEqual((m.zmm[20] >> 448) & ((1 << 64) - 1), 0x8888888888888888)
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), packq(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={3: 1}, zmm={20: packq(OLD), 21: packq(SRC1), 4: packq(SRC2)})
            m.step(dec(mod, [98,225,213,195,109,228]))
            self.assertEqual(m.zmm[20] & ((1 << 64) - 1), 0x1111111111111111)
            self.assertEqual(m.zmm[20] >> 64, 0)
if __name__ == "__main__": unittest.main()
