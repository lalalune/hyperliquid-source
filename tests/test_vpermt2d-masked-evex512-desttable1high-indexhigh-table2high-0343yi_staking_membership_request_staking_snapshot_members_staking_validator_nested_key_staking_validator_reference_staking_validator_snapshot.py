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
IDX[0], IDX[1], IDX[2], IDX[3] = 0, 15, 16, 31
IDX[4], IDX[5], IDX[6], IDX[7] = 32, 47, 48, 0xFFFFFFFF
TAB1 = [(i * 0x01010101 + 7) & 0xFFFFFFFF for i in range(16)]
TAB2 = [(i * 0x11111111 + 0x80000080) & 0xFFFFFFFF for i in range(16)]
def model(mask, z, idx=None, tab1=None, tab2=None):
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            tab = tab2 if idx[lane] & 16 else tab1
            out.append(tab[idx[lane] & 15])
        elif z: out.append(0)
        else: out.append(tab1[lane])
    return pack(out)
BASE = [98, 162, 93, 195, 126, 235]
class MaskedEvex512DestTable1HighIndexHighTable2High(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 93, 195, 126, 235],21,('x',19),331), ([98, 162, 93, 67, 126, 235],21,('x',19),323), ([98, 162, 125, 65, 126, 192],16,('x',16),257), ([98, 2, 5, 199, 126, 255],31,('x',31),511), ([98, 2, 53, 69, 126, 201],25,('x',25),405), ([98, 34, 117, 198, 126, 226],28,('x',18),286), ([98, 2, 61, 66, 126, 192],24,('x',24),386), ([98, 130, 21, 195, 126, 222],19,('x',30),475), ([98, 34, 109, 68, 126, 241],30,('x',17),292), ([98, 130, 13, 71, 126, 245],22,('x',29),487), ([98, 34, 85, 193, 126, 214],26,('x',22),345), ([98, 130, 37, 70, 126, 210],18,('x',26),438)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2d", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA0),(1,0xA1),(1,0xA3),(1,0xA6),(1,0xAA),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(2,0x5F),(3,0x03),(3,0x23),(3,0xE3),(3,0xD3),(3,0xCB),(3,0xC0),(4,0x7C),(4,0x7D),(4,0x75),(4,0x8E),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 16) - 1, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(TAB1) | (0xFF << 512), 20: pack(IDX), 19: pack(TAB2)})
                        m.step(dec(mod, [98, 162, 93, 197, 126, 235] if z else [98, 162, 93, 69, 126, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(IDX)); self.assertEqual(m.zmm[19], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(IDX)})
                m.step(dec(mod, [98, 2, 5, 199, 126, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0, 1, idx=IDX, tab1=IDX, tab2=IDX))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(IDX)})
                m.step(dec(mod, [98, 162, 125, 65, 126, 192]))
                self.assertEqual(m.zmm[16], model(0x5555, 0, idx=IDX, tab1=IDX, tab2=IDX))
                m = machine(mod, k={2: 0xAAAA}, zmm={25: pack(IDX), 18: pack(TAB2)})
                m.step(dec(mod, [98, 34, 53, 66, 126, 202]))
                self.assertEqual(m.zmm[25], model(0xAAAA, 0, idx=IDX, tab1=IDX, tab2=TAB2))
                m = machine(mod, k={2: 0xAAAA}, zmm={25: pack(TAB1), 20: pack(IDX)})
                m.step(dec(mod, [98, 2, 93, 194, 126, 201]))
                self.assertEqual(m.zmm[25], model(0xAAAA, 1, idx=IDX, tab1=TAB1, tab2=TAB1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(TAB1), 20: pack(IDX), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 93, 69, 126, 235])); self.assertEqual(m.zmm[21], pack(TAB1))
            m = machine(mod, k={5: 0}, zmm={21: pack(TAB1), 20: pack(IDX), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 93, 197, 126, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={21: pack(TAB1), 20: pack(IDX), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 93, 197, 126, 235])); self.assertEqual(m.zmm[21], model(1 << 15, 1))
if __name__ == "__main__": unittest.main()
