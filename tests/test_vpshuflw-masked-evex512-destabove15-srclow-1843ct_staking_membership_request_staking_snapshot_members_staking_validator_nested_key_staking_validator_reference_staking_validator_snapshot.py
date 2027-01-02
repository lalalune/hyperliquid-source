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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC = [0x1000 + i for i in range(32)]
OLD = [0xF000 + i for i in range(32)]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            off = lane & 7
            out.append(src[(lane & ~7) | (((imm >> (2 * off)) & 3) if off < 4 else off)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)
FULL = 0xFFFFFFFF
class MaskedReg512DestAbove15SrcLowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,127,75,112,228,27],20,("x",4),435),([98,225,127,203,112,228,228],20,("x",4),3659),([98,225,127,73,112,192,0],16,("x",0),1),([98,65,127,207,112,255,255],31,("x",15),4095),([98,193,127,74,112,201,57],17,("x",9),914),([98,65,127,205,112,196,141],24,("x",12),2269),([98,225,127,78,112,223,39],19,("x",7),630),([98,65,127,204,112,230,198],28,("x",14),3180),([98,225,127,73,112,250,78],23,("x",2),1249),([98,65,127,203,112,211,147],26,("x",11),2363),([98,65,127,79,112,240,114],30,("x",8),1831),([98,225,127,202,112,211,90],18,("x",3),1450)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshuflw", ("x", a), b, 2, cc, 7))
                base = [98,225,127,75,112,228,27]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(2,255),(2,125),(2,126),(2,124),(2,119),(2,95),(3,72),(3,91),(3,67),(3,11),(3,43),(3,107),(4,113),(4,111),(4,255),(5,100),(5,36),(5,164)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF2] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    m = machine(mod, k={3: mask}, zmm={20: packw(OLD), 4: packw(SRC)})
                    m.step(dec(mod, [98,225,127,75,112,228,27]))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: packw(OLD), 4: packw(SRC)})
                    m.step(dec(mod, [98,225,127,203,112,228,228]))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={7: FULL}, zmm={31: packw(OLD), 15: packw(SRC)})
                m.step(dec(mod, [98,65,127,207,112,255,255])); self.assertEqual(m.zmm[31], model(SRC, OLD, FULL, 1, 0xFF))
                m = machine(mod, k={1: 0x55555555}, zmm={16: packw(OLD), 0: packw(SRC)})
                m.step(dec(mod, [98,225,127,73,112,192,0])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x55555555, 0, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={17: packw(OLD), 9: packw(SRC)})
                m.step(dec(mod, [98,193,127,74,112,201,57])); self.assertEqual(m.zmm[17], model(SRC, OLD, 0xAAAAAAAA, 0, 0x39))
                m = machine(mod, k={5: FULL}, zmm={24: packw(OLD), 12: packw(SRC)})
                m.step(dec(mod, [98,65,127,205,112,196,141])); self.assertEqual(m.zmm[24], model(SRC, OLD, FULL, 1, 0x8D))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={20: packw(OLD), 4: packw(SRC)})
            m.step(dec(mod, [98,225,127,75,112,228,27]))
            self.assertEqual([(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)],
                             [SRC[3], SRC[2], SRC[1], SRC[0], SRC[4], SRC[5], SRC[6], SRC[7],
                              SRC[11], SRC[10], SRC[9], SRC[8], SRC[12], SRC[13], SRC[14], SRC[15],
                              SRC[19], SRC[18], SRC[17], SRC[16], SRC[20], SRC[21], SRC[22], SRC[23],
                              SRC[27], SRC[26], SRC[25], SRC[24], SRC[28], SRC[29], SRC[30], SRC[31]])
            m = machine(mod, k={3: FULL}, zmm={20: packw(OLD), 4: packw(SRC)})
            m.step(dec(mod, [98,225,127,203,112,228,228])); self.assertEqual(m.zmm[20], packw(SRC))
            m = machine(mod, k={3: 0}, zmm={20: packw(OLD), 4: packw(SRC)})
            m.step(dec(mod, [98,225,127,75,112,228,27])); self.assertEqual(m.zmm[20], packw(OLD))
            m = machine(mod, k={3: 0}, zmm={20: packw(OLD), 4: packw(SRC)})
            m.step(dec(mod, [98,225,127,203,112,228,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: packw(OLD), 4: packw(SRC)})
            m.step(dec(mod, [98,225,127,75,112,228,27]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, SRC[31])
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), packw(OLD) & ((1 << 496) - 1))
            m = machine(mod, k={3: 1}, zmm={20: packw(OLD), 4: packw(SRC)})
            m.step(dec(mod, [98,225,127,203,112,228,228]))
            self.assertEqual(m.zmm[20] & 0xFFFF, SRC[0])
            self.assertEqual(m.zmm[20] >> 16, 0)
if __name__ == "__main__": unittest.main()
