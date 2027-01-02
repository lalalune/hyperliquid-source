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
    return sum((1 << i) for i in range(16) if mask >> i & 1 and not a[i] & b[i])
ALL = (1 << 16) - 1
BASE = [98, 242, 94, 66, 39, 220]
class MaskedReg512FirstHighSecondLowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 94, 66, 39, 220],3,('x',4),322), ([98, 242, 126, 71, 39, 200],1,('x',0),263), ([98, 210, 6, 65, 39, 255],7,('x',15),497), ([98, 210, 54, 69, 39, 209],2,('x',9),405), ([98, 242, 30, 67, 39, 241],6,('x',1),451), ([98, 210, 70, 70, 39, 200],1,('x',8),374), ([98, 210, 102, 68, 39, 227],4,('x',11),308), ([98, 242, 46, 71, 39, 234],5,('x',2),423)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmd", ("k", a), b, 16, cc, 6))
                bad = []
                for idx, val in [(1,0x72),(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(1,0xF6),(2,0xDE),(2,0x5D),(2,0x5C),(2,0x5F),(2,0x5A),(3,0xC2),(3,0x22),(3,0x02),(3,0x62),(3,0x52),(3,0x4A),(3,0x40),(4,0x26),(4,0x28),(5,0x9C),(5,0x5C),(5,0x1C),(5,0xC4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F, 0xF0F0, ALL | (0xFFFF << 16)]:
                    m = machine(mod, k={2: mask, 3: (1 << 64) - 1}, zmm={20: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98, 242, 94, 66, 39, 220]))
                    self.assertEqual(m.k[3], model(A, B, mask), hex(mask))
                m = machine(mod, k={1: ALL}, zmm={31: pack32(A), 15: pack32(B)})
                m.step(dec(mod, [98, 210, 6, 65, 39, 255])); self.assertEqual(m.k[7], model(A, B, ALL))
                m = machine(mod, k={7: 0x5555}, zmm={16: pack32(A), 0: pack32(B)})
                m.step(dec(mod, [98, 242, 126, 71, 39, 200])); self.assertEqual(m.k[1], model(A, B, 0x5555))
                m = machine(mod, k={3: 0xAAAA}, zmm={28: pack32(B), 1: pack32(A)})
                m.step(dec(mod, [98, 242, 30, 67, 39, 241])); self.assertEqual(m.k[6], model(B, A, 0xAAAA))
                m = machine(mod, k={5: ALL}, zmm={25: pack32(A), 9: pack32(B)})
                m.step(dec(mod, [98, 210, 54, 69, 39, 209])); self.assertEqual(m.k[2], model(A, B, ALL))
                # destination equal to writemask: read first
                m = machine(mod, k={2: ALL}, zmm={20: pack32(A), 4: pack32(B)})
                m.step(dec(mod, [98, 242, 94, 66, 39, 212])); self.assertEqual(m.k[2], model(A, B, ALL))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL, 3: (1 << 64) - 1}, zmm={20: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98, 242, 94, 66, 39, 220]))
            self.assertEqual(m.k[3], 0x76F6)
            self.assertEqual(m.k[3] >> 16, 0)
            m = machine(mod, k={2: 0, 3: (1 << 64) - 1}, zmm={20: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98, 242, 94, 66, 39, 220])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={2: 1 << 14}, zmm={20: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98, 242, 94, 66, 39, 220])); self.assertEqual(m.k[3], 1 << 14)
            m = machine(mod, k={2: 0xFF}, zmm={20: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98, 242, 94, 66, 39, 220])); self.assertEqual(m.k[3], 0xF6)
if __name__ == "__main__": unittest.main()
