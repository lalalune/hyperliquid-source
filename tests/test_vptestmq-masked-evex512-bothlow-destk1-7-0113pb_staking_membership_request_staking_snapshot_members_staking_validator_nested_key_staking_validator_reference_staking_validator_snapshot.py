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
BASE = [98, 242, 221, 77, 39, 222]
class MaskedReg512BothLowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 221, 77, 39, 222],3,('x',6),69), ([98, 242, 253, 73, 39, 200],1,('x',0),1), ([98, 210, 133, 79, 39, 255],7,('x',15),247), ([98, 210, 181, 77, 39, 217],3,('x',9),149), ([98, 210, 149, 77, 39, 238],5,('x',14),213), ([98, 242, 237, 78, 39, 227],4,('x',3),38), ([98, 210, 181, 74, 39, 242],6,('x',10),146), ([98, 242, 221, 74, 39, 213],2,('x',5),66), ([98, 242, 253, 79, 39, 200],1,('x',0),7), ([98, 210, 133, 73, 39, 255],7,('x',15),241), ([98, 242, 221, 75, 39, 222],3,('x',6),67), ([98, 210, 165, 76, 39, 212],2,('x',12),180)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmq", ("k", a), b, 8, cc, 6))
                bad = []
                for idx, val in [(1,0x72),(1,0xB2),(1,0xE2),(1,0xFA),(1,0xF6),(1,0xF0),(1,0xF1),(1,0xF3),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xCD),(3,0x0D),(3,0x2D),(3,0x6D),(3,0x5D),(3,0x45),(3,0x48),(4,0x26),(4,0x00),(5,0x9E),(5,0x1E),(5,0xC6)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, FULL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: 0xFFFF, 5: mask}, zmm={4: pack(SRC1), 6: pack(SRC2)})
                    m.step(dec(mod, [98, 242, 221, 77, 39, 222]))
                    self.assertEqual(m.k[3], model(SRC1, SRC2, mask), hex(mask))
                    self.assertEqual(m.k[5], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1)})
                m.step(dec(mod, [98, 242, 253, 73, 39, 200])); self.assertEqual(m.k[1], model(SRC1, SRC1, FULL))
                m = machine(mod, k={7: 0xAA}, zmm={15: pack(SRC1)})
                m.step(dec(mod, [98, 210, 133, 79, 39, 255])); self.assertEqual(m.k[7], model(SRC1, SRC1, 0xAA))
                m = machine(mod, k={5: 0x55}, zmm={9: pack(SRC1)})
                m.step(dec(mod, [98, 210, 181, 77, 39, 217])); self.assertEqual(m.k[3], model(SRC1, SRC1, 0x55))
                m = machine(mod, k={5: FULL}, zmm={13: pack(SRC2), 14: pack(SRC1)})
                m.step(dec(mod, [98, 210, 149, 77, 39, 238])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL))
                m = machine(mod, k={3: 0xF0}, zmm={4: pack(SRC1), 6: pack(SRC2)})
                m.step(dec(mod, [98, 242, 221, 75, 39, 222])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0))
                m = machine(mod, k={4: 0x3C}, zmm={11: pack(SRC1), 12: pack(SRC2)})
                m.step(dec(mod, [98, 210, 165, 76, 39, 212])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x3C))
    def test_anchors(self):
        for mod in MODULES:
            self.assertEqual(model(SRC1, SRC2, FULL), 0x68)
            m = machine(mod, k={3: 0xFFFF, 5: FULL}, zmm={4: pack([0]*8), 6: pack([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={5: FULL}, zmm={4: pack([0xFFFFFFFFFFFFFFFF]*8), 6: pack([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], FULL)
            m = machine(mod, k={5: FULL}, zmm={4: pack([1]*8), 6: pack([2]*8)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={5: FULL}, zmm={4: pack([1]*8), 6: pack([1]*8)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], FULL)
            m = machine(mod, k={3: 0xFFFF, 5: 0}, zmm={4: pack([0]*8), 6: pack([0]*8)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={3: 0xFFFF, 5: 1 << 7}, zmm={4: pack([0xFFFFFFFFFFFFFFFF]*8), 6: pack([0xFFFFFFFFFFFFFFFF]*8)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], 1 << 7)
            m = machine(mod, k={5: 0xAA}, zmm={4: pack(SRC1), 6: pack(SRC2)})
            m.step(dec(mod, [98, 242, 221, 77, 39, 222])); self.assertEqual(m.k[3], 0x68 & 0xAA)
if __name__ == "__main__": unittest.main()
