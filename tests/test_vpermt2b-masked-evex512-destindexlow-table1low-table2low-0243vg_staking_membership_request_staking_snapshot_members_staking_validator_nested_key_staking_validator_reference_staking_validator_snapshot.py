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
IDX[0], IDX[1], IDX[2], IDX[3] = 0, 63, 64, 127
IDX[4], IDX[5], IDX[6], IDX[7] = 128, 191, 192, 255
TAB1 = [(i * 3 + 7) & 0xFF for i in range(64)]
TAB2 = [(i * 5 + 129) & 0xFF for i in range(64)]
def model(mask, z, idx=None, tab1=None, tab2=None):
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            tab = tab2 if idx[lane] & 64 else tab1
            out.append(tab[idx[lane] & 63])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack(out)
BASE = [98, 242, 93, 203, 125, 235]
class MaskedEvex512DestIndexLowTable1LowTable2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 93, 203, 125, 235],5,('x',3),75), ([98, 242, 93, 75, 125, 235],5,('x',3),67), ([98, 242, 125, 73, 125, 192],0,('x',0),1), ([98, 82, 5, 207, 125, 255],15,('x',15),255), ([98, 82, 53, 77, 125, 201],9,('x',9),149), ([98, 114, 117, 206, 125, 226],12,('x',2),30), ([98, 82, 61, 74, 125, 192],8,('x',8),130), ([98, 210, 21, 203, 125, 222],3,('x',14),219), ([98, 114, 109, 76, 125, 241],14,('x',1),36), ([98, 210, 13, 79, 125, 245],6,('x',13),231), ([98, 114, 85, 201, 125, 214],10,('x',6),89), ([98, 210, 37, 78, 125, 210],2,('x',10),182)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2b", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF1),(1,0xF3),(1,0xF0),(1,0xF6),(1,0xFA),(2,0xDD),(2,0x5C),(2,0x5E),(2,0x5F),(2,0x59),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x7C),(4,0x7E),(4,0x8D),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(IDX) | (0xFF << 512), 4: pack(TAB1), 3: pack(TAB2)})
                        m.step(dec(mod, [98, 242, 93, 205, 125, 235] if z else [98, 242, 93, 77, 125, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(TAB1)); self.assertEqual(m.zmm[3], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={15: pack(IDX)})
                m.step(dec(mod, [98, 82, 5, 207, 125, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0F0F0F0F0F0F0, 1, idx=IDX, tab1=IDX, tab2=IDX))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(IDX)})
                m.step(dec(mod, [98, 242, 125, 73, 125, 192]))
                self.assertEqual(m.zmm[0], model(0x5555555555555555, 0, idx=IDX, tab1=IDX, tab2=IDX))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(IDX), 2: pack(TAB2)})
                m.step(dec(mod, [98, 114, 53, 74, 125, 202]))
                self.assertEqual(m.zmm[9], model(0xAAAAAAAAAAAAAAAA, 0, idx=IDX, tab1=IDX, tab2=TAB2))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(IDX), 4: pack(TAB1)})
                m.step(dec(mod, [98, 82, 93, 202, 125, 201]))
                self.assertEqual(m.zmm[9], model(0xAAAAAAAAAAAAAAAA, 1, idx=IDX, tab1=TAB1, tab2=IDX))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(IDX), 4: pack(TAB1), 3: pack(TAB2)})
            m.step(dec(mod, [98, 242, 93, 77, 125, 235])); self.assertEqual(m.zmm[5], pack(IDX))
            m = machine(mod, k={5: 0}, zmm={5: pack(IDX), 4: pack(TAB1), 3: pack(TAB2)})
            m.step(dec(mod, [98, 242, 93, 205, 125, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 63}, zmm={5: pack(IDX), 4: pack(TAB1), 3: pack(TAB2)})
            m.step(dec(mod, [98, 242, 93, 205, 125, 235])); self.assertEqual(m.zmm[5], model(1 << 63, 1))
if __name__ == "__main__": unittest.main()
