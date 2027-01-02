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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [2143289344, 2139095041, 0, 2147483648, 2139095040, 4286578688, 1, 2147483649, 3217031168, 1069547520, 4290847557, 4288675840, 8388607, 3221225472, 1073741824, 2155872255]
CLS = [0, 7, 1, 2, 3, 4, 5, 5, 6, -1, 0, 7, 5, 6, -1, 5]
def model(old, mask, imm):
    out = old & 0xFFFF
    for lane in range(16):
        if mask >> lane & 1:
            if CLS[lane] >= 0 and (imm >> CLS[lane] & 1): out |= 1 << lane
            else: out &= ~(1 << lane)
    return out & 0xFFFF
BASE = [98, 243, 125, 74, 102, 220, 85]
class MaskedReg512SrcLowKDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 243, 125, 74, 102, 220, 85],3,('x',4),682), ([98, 243, 125, 73, 102, 200, 0],1,('x',0),1), ([98, 211, 125, 79, 102, 255, 255],7,('x',15),2047), ([98, 211, 125, 77, 102, 209, 129],2,('x',9),1037), ([98, 211, 125, 78, 102, 228, 66],4,('x',12),534), ([98, 243, 125, 75, 102, 233, 24],5,('x',1),195), ([98, 211, 125, 76, 102, 240, 126],6,('x',8),1012), ([98, 211, 125, 79, 102, 207, 165],1,('x',15),1327), ([98, 243, 125, 73, 102, 248, 60],7,('x',0),481), ([98, 243, 125, 75, 102, 213, 153],2,('x',5),1227), ([98, 211, 125, 74, 102, 222, 36],3,('x',14),290), ([98, 243, 125, 78, 102, 247, 0],6,('x',7),6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfpclassps", ("k", a), b, 16, cc, 7))
                bad = []
                for idx, val in [(1,0xB3),(1,0x93),(1,0xF2),(1,0x73),(1,0xD7),(1,0xC3),(2,0xFD),(2,0x75),(2,0x7E),(2,0x7F),(2,0x6D),(2,0x79),(3,0xCA),(3,0x0A),(3,0x6A),(3,0x5A),(3,0x42),(3,0x40),(4,0x65),(4,0x67),(4,0x00),(4,0xFF),(5,0xC4),(5,0x84),(5,0x44)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 255, 0x5A, 0x81, 0x01, 0x80, 0x20, 0x40, 0x3C, 0xA5]:
                    for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask, 3: 0xBEEF}, zmm={4: pack(SRC)})
                        m.step(dec(mod, [98, 243, 125, 74, 102, 220, imm]))
                        self.assertEqual(m.k[3], model(0xBEEF, mask, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.k[2], mask)
                m = machine(mod, k={2: 0xAAAA}, zmm={4: pack(SRC)})
                m.step(dec(mod, [98, 243, 125, 74, 102, 212, 255])); self.assertEqual(m.k[2], model(0xAAAA, 0xAAAA, 0xFF))
                m = machine(mod, k={7: 65535}, zmm={15: pack(SRC)})
                m.step(dec(mod, [98, 211, 125, 79, 102, 255, 255])); self.assertEqual(m.k[7], model(65535, 65535, 255))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(SRC)})
                m.step(dec(mod, [98, 243, 125, 73, 102, 200, 0])); self.assertEqual(m.k[1], model(0x5555, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA, 3: 0x1234}, zmm={9: pack(SRC)})
                m.step(dec(mod, [98, 211, 125, 77, 102, 217, 129])); self.assertEqual(m.k[3], model(0x1234, 0xAAAA, 0x81))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535, 3: 0}, zmm={4: pack(SRC)})
            m.step(dec(mod, [98, 243, 125, 74, 102, 220, 255]))
            self.assertEqual(m.k[3], 0xFFFF & ~((1 << 9) | (1 << 14)))
            m = machine(mod, k={2: 65535, 3: 0xFFFF}, zmm={4: pack(SRC)})
            m.step(dec(mod, [98, 243, 125, 74, 102, 220, 0])); self.assertEqual(m.k[3], 0)
            for bit, lanes in [(0, [0, 10]), (1, [2]), (2, [3]), (3, [4]), (4, [5]), (5, [6, 7, 12, 15]), (6, [8, 13]), (7, [1, 11])]:
                m = machine(mod, k={2: 65535, 3: 0}, zmm={4: pack(SRC)})
                m.step(dec(mod, [98, 243, 125, 74, 102, 220, 1 << bit]))
                self.assertEqual(m.k[3], sum(1 << i for i in lanes), bit)
            m = machine(mod, k={2: 0, 3: 0xBEEF}, zmm={4: pack(SRC)})
            m.step(dec(mod, [98, 243, 125, 74, 102, 220, 255])); self.assertEqual(m.k[3], 0xBEEF)
            m = machine(mod, k={2: 32768, 3: 0}, zmm={4: pack(SRC)})
            m.step(dec(mod, [98, 243, 125, 74, 102, 220, 32])); self.assertEqual(m.k[3], 32768)
if __name__ == "__main__": unittest.main()
