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
IDX = [(i * 37 + 11) & 0xFF for i in range(64)]
IDX[0], IDX[1], IDX[2], IDX[3], IDX[4] = 0, 63, 64, 127, 255
TAB = [(i * 3 + 7) & 0xFF for i in range(64)]
OLD = [(255 - i) & 0xFF for i in range(64)]
def model(mask, z, idx=None, tab=None, old=None):
    idx = IDX if idx is None else idx; tab = TAB if tab is None else tab; old = OLD if old is None else old
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(tab[idx[lane] & 63])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 85, 203, 141, 236]
class MaskedEvex512DestHighIndexLowTableHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 85, 203, 141, 236],21,('x',20),91), ([98, 162, 85, 75, 141, 236],21,('x',20),83), ([98, 162, 125, 73, 141, 192],16,('x',16),1), ([98, 2, 5, 207, 141, 255],31,('x',31),255), ([98, 2, 53, 77, 141, 204],25,('x',28),149), ([98, 2, 117, 206, 141, 225],28,('x',25),30), ([98, 2, 61, 74, 141, 192],24,('x',24),130), ([98, 130, 21, 203, 141, 222],19,('x',30),219), ([98, 34, 109, 76, 141, 242],30,('x',18),36), ([98, 130, 13, 79, 141, 243],22,('x',27),231), ([98, 34, 85, 201, 141, 213],26,('x',21),89), ([98, 130, 37, 78, 141, 213],18,('x',29),182)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermb", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA3),(1,0xA1),(1,0xA6),(2,0xD5),(2,0x51),(2,0x54),(2,0x56),(2,0x57),(3,0xC3),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xDB),(3,0xC8),(4,0x8C),(4,0x8E),(5,0x6C),(5,0x2C),(5,0xAC)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={3: mask}, zmm={21: pack(OLD) | (0xFF << 512), 5: pack(IDX), 20: pack(TAB)})
                        m.step(dec(mod, [98, 162, 85, 203, 141, 236] if z else [98, 162, 85, 75, 141, 236]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[5], pack(IDX)); self.assertEqual(m.zmm[20], pack(TAB))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={31: pack(TAB), 15: pack(IDX)})
                m.step(dec(mod, [98, 2, 5, 207, 141, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0F0F0F0F0F0F0, 1, old=TAB))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(OLD), 0: pack(IDX)})
                m.step(dec(mod, [98, 162, 125, 73, 141, 192]))
                self.assertEqual(m.zmm[16], model(0x5555555555555555, 0, tab=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={21: pack(OLD), 5: pack(IDX), 20: pack(TAB)})
            m.step(dec(mod, [98, 162, 85, 75, 141, 236])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={21: pack(OLD), 5: pack(IDX), 20: pack(TAB)})
            m.step(dec(mod, [98, 162, 85, 203, 141, 236])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={3: 1 << 63}, zmm={21: pack(OLD), 5: pack(IDX), 20: pack(TAB)})
            m.step(dec(mod, [98, 162, 85, 203, 141, 236])); self.assertEqual(m.zmm[21], model(1 << 63, 1))
if __name__ == "__main__": unittest.main()
