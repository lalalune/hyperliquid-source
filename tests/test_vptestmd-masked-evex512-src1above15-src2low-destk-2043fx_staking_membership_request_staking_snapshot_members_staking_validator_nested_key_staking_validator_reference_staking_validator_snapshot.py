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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [4294967295, 0, 2863311530, 305419896, 1, 2147483648, 65535, 4294901760, 1431655765, 4042322160, 252645135, 2147483649, 2147483647, 65536, 1, 3735928559]
B = [1, 4294967295, 1431655765, 305419896, 0, 2147483647, 4294901760, 65535, 1431655765, 252645135, 4042322160, 2147483648, 2147483648, 65535, 2, 3735928559]
def model(a, b, mask):
    return sum((1 << i) for i in range(16) if mask >> i & 1 and a[i] & b[i])
ALL = (1 << 16) - 1
class MaskedReg512Src1Above15Src2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,242,85,66,39,220],3,('x',4),338),([98,210,5,65,39,255],7,('x',15),497),([98,242,125,71,39,192],0,('x',0),263),([98,210,21,70,39,233],5,('x',9),470),([98,210,117,67,39,214],2,('x',14),275),([98,210,29,68,39,240],6,('x',8),452),([98,242,93,69,39,207],1,('x',7),325),([98,210,61,66,39,228],4,('x',12),386)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmd", ("k", a), b, 16, cc, 6))
                base = [98,242,85,66,39,220]
                bad = []
                for idx, val in [(1,114),(1,178),(1,226),(1,250),(1,246),(1,241),(1,243),(1,240),(2,213),(2,81),(2,84),(2,86),(2,87),(3,194),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,38),(4,40),(4,231),(5,156),(5,92),(5,28)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F, 0xF0F0, ALL | (0xFFFF << 16)]:
                    m = machine(mod, k={2: mask, 3: (1 << 64) - 1}, zmm={21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,242,85,66,39,220]))
                    self.assertEqual(m.k[3], model(A, B, mask), hex(mask))
                m = machine(mod, k={1: ALL}, zmm={31: pack32(A), 15: pack32(B)})
                m.step(dec(mod, [98,210,5,65,39,255])); self.assertEqual(m.k[7], model(A, B, ALL))
                m = machine(mod, k={7: 0x5555}, zmm={16: pack32(A), 0: pack32(B)})
                m.step(dec(mod, [98,242,125,71,39,192])); self.assertEqual(m.k[0], model(A, B, 0x5555))
                m = machine(mod, k={6: 0xAAAA}, zmm={29: pack32(B), 9: pack32(A)})
                m.step(dec(mod, [98,210,21,70,39,233])); self.assertEqual(m.k[5], model(B, A, 0xAAAA))
                # destination equal to writemask: read first
                m = machine(mod, k={2: ALL}, zmm={17: pack32(A), 14: pack32(B)})
                m.step(dec(mod, [98,210,117,66,39,214])); self.assertEqual(m.k[2], model(A, B, ALL))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL, 3: (1 << 64) - 1}, zmm={21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,242,85,66,39,220]))
            self.assertEqual(m.k[3], 0x8909)
            self.assertEqual(m.k[3] >> 16, 0)
            m = machine(mod, k={2: 0, 3: (1 << 64) - 1}, zmm={21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,242,85,66,39,220])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,242,85,66,39,220])); self.assertEqual(m.k[3], 1 << 15)
            m = machine(mod, k={2: 0xFF}, zmm={21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,242,85,66,39,220])); self.assertEqual(m.k[3], 0x09)
if __name__ == "__main__": unittest.main()
