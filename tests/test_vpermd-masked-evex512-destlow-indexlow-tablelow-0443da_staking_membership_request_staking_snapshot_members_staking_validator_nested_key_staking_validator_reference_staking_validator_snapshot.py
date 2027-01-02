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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
IDX = [(i * 37 + 11) & 0xFFFFFFFF for i in range(16)]
IDX[0], IDX[1], IDX[2], IDX[3], IDX[4], IDX[5], IDX[6], IDX[7] = 0, 15, 16, 31, 32, 47, 0xFFFFFFF0, 0xFFFFFFFF
TAB = [(0x20000000 + i * 5 + 9) & 0xFFFFFFFF for i in range(16)]
OLD = [(0x30000000 + i * 7 + 13) & 0xFFFFFFFF for i in range(16)]
def model(mask, z, idx=None, tab=None, old=None):
    idx = IDX if idx is None else idx; tab = TAB if tab is None else tab; old = OLD if old is None else old
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(tab[idx[lane] & 15])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 242, 93, 203, 54, 235]
class MaskedEvex512DestLowIndexLowTableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 93, 203, 54, 235],5,('x',3),75), ([98, 242, 93, 75, 54, 235],5,('x',3),67), ([98, 242, 125, 73, 54, 192],0,('x',0),1), ([98, 82, 5, 207, 54, 255],15,('x',15),255), ([98, 82, 53, 77, 54, 204],9,('x',12),149), ([98, 82, 69, 206, 54, 225],12,('x',9),126), ([98, 82, 13, 74, 54, 192],8,('x',8),226), ([98, 210, 21, 203, 54, 222],3,('x',14),219), ([98, 114, 109, 76, 54, 242],14,('x',2),36), ([98, 210, 37, 79, 54, 243],6,('x',11),183), ([98, 114, 85, 201, 54, 213],10,('x',5),89), ([98, 210, 21, 78, 54, 213],2,('x',13),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(3,0xEB),(3,0xAB),(3,0x8B),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x37),(4,0x35),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 4: pack(IDX), 3: pack(TAB)})
                        m.step(dec(mod, [98, 242, 93, 205, 54, 235] if z else [98, 242, 93, 77, 54, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(IDX)); self.assertEqual(m.zmm[3], pack(TAB))
                m = machine(mod, k={7: 0xF0F0}, zmm={15: pack(OLD), 14: pack(IDX)})
                m.step(dec(mod, [98, 82, 13, 207, 54, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0, 1, tab=OLD))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 1: pack(IDX)})
                m.step(dec(mod, [98, 242, 117, 73, 54, 192]))
                self.assertEqual(m.zmm[0], model(0x5555, 0, tab=OLD))
                m = machine(mod, k={5: 0xAAAA}, zmm={5: pack(IDX), 3: pack(TAB)})
                m.step(dec(mod, [98, 242, 85, 77, 54, 235]))
                self.assertEqual(m.zmm[5], model(0xAAAA, 0, old=IDX))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(IDX)})
                m.step(dec(mod, [98, 82, 5, 207, 54, 255]))
                self.assertEqual(m.zmm[15], model(0xFFFF, 1, tab=IDX, old=IDX))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 242, 93, 77, 54, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 242, 93, 205, 54, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={5: pack(OLD), 4: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 242, 93, 205, 54, 235])); self.assertEqual(m.zmm[5], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={5: pack(OLD), 4: pack(IDX)})
            m.step(dec(mod, [98, 242, 93, 77, 54, 237])); self.assertEqual(m.zmm[5], model(0xFFFF, 0, tab=OLD))
if __name__ == "__main__": unittest.main()
