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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC = [0xA0000000 + i for i in range(16)]
OLD = [0x0F000000 + i for i in range(16)]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(src[(lane & ~3) | (imm >> (2 * (lane & 3)) & 3)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packd(out)
FULL = 0xFFFF
class MaskedReg512DestAbove15SrcLowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,227,125,75,4,228,27],20,('x',4),435),([98,227,125,203,4,228,228],20,('x',4),3659),([98,227,125,73,4,192,0],16,('x',0),1),([98,67,125,207,4,255,255],31,('x',15),4095),([98,195,125,74,4,201,108],17,('x',9),1730),([98,67,125,205,4,196,147],24,('x',12),2365),([98,227,125,78,4,223,57],19,('x',7),918),([98,67,125,204,4,230,198],28,('x',14),3180),([98,227,125,73,4,250,90],23,('x',2),1441),([98,67,125,203,4,211,165],26,('x',11),2651),([98,67,125,79,4,240,30],30,('x',8),487),([98,227,125,202,4,211,135],18,('x',3),2170)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermilps", ("x", a), b, 16, cc, 7))
                base = [98,227,125,75,4,228,27]
                bad = []
                for idx, val in [(1,243),(1,163),(1,226),(1,225),(1,239),(2,253),(2,117),(2,121),(2,124),(2,126),(3,72),(3,91),(3,11),(3,43),(3,107),(3,67),(4,5),(4,0),(5,164),(5,100),(5,12)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x1B, 0xE4, 0x00, 0xFF, 0x6C, 0x93, 0x39]:
                    for mask in [0, FULL, 0xAAAA, 0x5555, 0x8001, 0x0FF0]:
                        m = machine(mod, k={3: mask}, zmm={20: packd(OLD), 4: packd(SRC)})
                        raw = [98,227,125,75,4,228,imm]
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={3: mask}, zmm={20: packd(OLD), 4: packd(SRC)})
                        m.step(dec(mod, [98,227,125,203,4,228,imm]))
                        self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                m = machine(mod, k={7: FULL}, zmm={31: packd(OLD), 15: packd(SRC)})
                m.step(dec(mod, [98,67,125,207,4,255,255])); self.assertEqual(m.zmm[31], model(SRC, OLD, FULL, 1, 0xFF))
                m = machine(mod, k={1: 0x5555}, zmm={16: packd(OLD), 0: packd(SRC)})
                m.step(dec(mod, [98,227,125,73,4,192,0])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x5555, 0, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: packd(OLD), 9: packd(SRC)})
                m.step(dec(mod, [98,195,125,74,4,201,108])); self.assertEqual(m.zmm[17], model(SRC, OLD, 0xAAAA, 0, 0x6C))
                m = machine(mod, k={5: FULL}, zmm={24: packd(OLD), 12: packd(SRC)})
                m.step(dec(mod, [98,67,125,205,4,196,147])); self.assertEqual(m.zmm[24], model(SRC, OLD, FULL, 1, 0x93))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x1B reverses dwords within each 128-bit lane only
            m = machine(mod, k={3: FULL}, zmm={20: packd(OLD), 4: packd(SRC)})
            m.step(dec(mod, [98,227,125,75,4,228,27]))
            self.assertEqual([(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)],
                             [SRC[3], SRC[2], SRC[1], SRC[0], SRC[7], SRC[6], SRC[5], SRC[4],
                              SRC[11], SRC[10], SRC[9], SRC[8], SRC[15], SRC[14], SRC[13], SRC[12]])
            # imm 0xE4 is identity, imm 0x00 broadcasts lane dword 0, 0xFF lane dword 3
            m = machine(mod, k={3: FULL}, zmm={20: packd(OLD), 4: packd(SRC)})
            m.step(dec(mod, [98,227,125,75,4,228,228])); self.assertEqual(m.zmm[20], packd(SRC))
            m = machine(mod, k={3: FULL}, zmm={20: packd(OLD), 4: packd(SRC)})
            m.step(dec(mod, [98,227,125,75,4,228,0]))
            self.assertEqual([(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)],
                             [SRC[0]] * 4 + [SRC[4]] * 4 + [SRC[8]] * 4 + [SRC[12]] * 4)
            m = machine(mod, k={3: 0}, zmm={20: packd(OLD), 4: packd(SRC)})
            m.step(dec(mod, [98,227,125,75,4,228,27])); self.assertEqual(m.zmm[20], packd(OLD))
            m = machine(mod, k={3: 0}, zmm={20: packd(OLD), 4: packd(SRC)})
            m.step(dec(mod, [98,227,125,203,4,228,27])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: packd(OLD), 4: packd(SRC)})
            m.step(dec(mod, [98,227,125,75,4,228,27]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, SRC[12])
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), packd(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
