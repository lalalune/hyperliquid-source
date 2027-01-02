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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
IDX = [0, 7, 8, 15, 16, 0xFFFFFFFFFFFFFFF9, 0x10 + 3, 0x123456789ABCDEF2]
TAB1 = [0x1111111111111111 * (i + 1) for i in range(8)]
TAB2 = [0xA5A5A5A5A5A5A500 + i for i in range(8)]
def model(mask, z, idx=None, tab1=None, tab2=None):
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            tab = tab2 if idx[lane] & 8 else tab1
            out.append(tab[idx[lane] & 7])
        elif z: out.append(0)
        else: out.append(tab1[lane])
    return pack(out)
BASE = [98, 162, 221, 203, 126, 235]
class MaskedEvex512DestTable1HighIndexLowTable2High(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 221, 203, 126, 235],21,('x',19),75), ([98, 162, 221, 75, 126, 235],21,('x',19),67), ([98, 162, 253, 73, 126, 192],16,('x',16),1), ([98, 2, 133, 207, 126, 255],31,('x',31),255), ([98, 2, 181, 77, 126, 201],25,('x',25),149), ([98, 34, 245, 206, 126, 226],28,('x',18),30), ([98, 2, 189, 74, 126, 192],24,('x',24),130), ([98, 130, 149, 203, 126, 222],19,('x',30),219), ([98, 34, 237, 76, 126, 241],30,('x',17),36), ([98, 130, 141, 79, 126, 245],22,('x',29),231), ([98, 34, 213, 201, 126, 214],26,('x',22),89), ([98, 130, 165, 78, 126, 210],18,('x',26),182)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2q", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA1),(1,0xA3),(1,0xA0),(1,0xA6),(1,0xAA),(2,0x5D),(2,0xDC),(2,0xDE),(2,0xDF),(2,0xD9),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x7C),(4,0x7D),(4,0x7F),(4,0x8D),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0xF0, 0x0F, 0xCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(TAB1) | (0xFF << 512), 4: pack(IDX), 19: pack(TAB2)})
                        m.step(dec(mod, [98, 162, 221, 205, 126, 235] if z else [98, 162, 221, 77, 126, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(IDX)); self.assertEqual(m.zmm[19], pack(TAB2))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(TAB1), 15: pack(IDX)})
                m.step(dec(mod, [98, 2, 133, 207, 126, 255]))
                self.assertEqual(m.zmm[31], model(0xF0, 1, idx=IDX, tab1=TAB1, tab2=TAB1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(TAB1), 0: pack(IDX)})
                m.step(dec(mod, [98, 162, 253, 73, 126, 192]))
                self.assertEqual(m.zmm[16], model(0x55, 0, idx=IDX, tab1=TAB1, tab2=TAB1))
                m = machine(mod, k={2: 0xAA}, zmm={25: pack(TAB1), 9: pack(IDX), 18: pack(TAB2)})
                m.step(dec(mod, [98, 34, 181, 74, 126, 202]))
                self.assertEqual(m.zmm[25], model(0xAA, 0, idx=IDX, tab1=TAB1, tab2=TAB2))
                m = machine(mod, k={2: 0xAA}, zmm={25: pack(TAB1), 4: pack(IDX)})
                m.step(dec(mod, [98, 2, 221, 202, 126, 201]))
                self.assertEqual(m.zmm[25], model(0xAA, 1, idx=IDX, tab1=TAB1, tab2=TAB1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(TAB1), 4: pack(IDX), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 221, 77, 126, 235])); self.assertEqual(m.zmm[21], pack(TAB1))
            m = machine(mod, k={5: 0}, zmm={21: pack(TAB1), 4: pack(IDX), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 221, 205, 126, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={21: pack(TAB1), 4: pack(IDX), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 221, 205, 126, 235])); self.assertEqual(m.zmm[21], model(1 << 7, 1))
if __name__ == "__main__": unittest.main()
