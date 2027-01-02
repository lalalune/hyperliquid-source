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
TAB1 = [(0x10000000 + i * 3 + 7) & 0xFFFFFFFF for i in range(16)]
TAB2 = [(0x20000000 + i * 5 + 9) & 0xFFFFFFFF for i in range(16)]
def model(mask, z, idx=None, tab1=None, tab2=None):
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2  # tab1=old dest, tab2=table
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(tab2[idx[lane] & 15])
        elif z: out.append(0)
        else: out.append(tab1[lane])
    return pack(out)
BASE = [98, 226, 93, 203, 22, 235]
class MaskedEvex512DestHighIndexLowTableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 93, 203, 22, 235],21,('x',3),75), ([98, 226, 93, 75, 22, 235],21,('x',3),67), ([98, 226, 125, 73, 22, 192],16,('x',0),1), ([98, 66, 5, 207, 22, 255],31,('x',15),255), ([98, 66, 53, 77, 22, 204],25,('x',12),149), ([98, 66, 117, 206, 22, 225],28,('x',9),30), ([98, 66, 61, 74, 22, 192],24,('x',8),130), ([98, 194, 21, 203, 22, 222],19,('x',14),219), ([98, 98, 109, 76, 22, 242],30,('x',2),36), ([98, 194, 13, 79, 22, 243],22,('x',11),231), ([98, 98, 85, 201, 22, 213],26,('x',5),89), ([98, 194, 37, 78, 22, 213],18,('x',13),182)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermps", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE3),(1,0xE1),(2,0xDD),(2,0x5C),(2,0x5F),(2,0x59),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xD3),(3,0xC3),(3,0xC8),(4,0x77),(4,0x7F),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(TAB1) | (0xFF << 512), 4: pack(IDX), 3: pack(TAB2)})
                        m.step(dec(mod, [98, 226, 93, 205, 22, 235] if z else [98, 226, 93, 77, 22, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(IDX)); self.assertEqual(m.zmm[3], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(IDX), 15: pack(TAB1)})  # old=IDX, index=table=TAB1
                m.step(dec(mod, [98, 66, 5, 207, 22, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0, 1, idx=TAB1, tab1=IDX, tab2=TAB1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(IDX), 0: pack(TAB2)})  # old=IDX, index=table=TAB2
                m.step(dec(mod, [98, 226, 125, 73, 22, 192]))
                self.assertEqual(m.zmm[16], model(0x5555, 0, idx=TAB2, tab1=IDX, tab2=TAB2))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(TAB1), 4: pack(IDX), 3: pack(TAB2)})
            m.step(dec(mod, [98, 226, 93, 77, 22, 235])); self.assertEqual(m.zmm[21], pack(TAB1))
            m = machine(mod, k={5: 0}, zmm={21: pack(TAB1), 4: pack(IDX), 3: pack(TAB2)})
            m.step(dec(mod, [98, 226, 93, 205, 22, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={21: pack(TAB1), 4: pack(IDX), 3: pack(TAB2)})
            m.step(dec(mod, [98, 226, 93, 205, 22, 235])); self.assertEqual(m.zmm[21], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={21: pack(TAB1), 3: pack(TAB2)})
            m.step(dec(mod, [98, 226, 101, 77, 22, 235])); self.assertEqual(m.zmm[21], model(0xFFFF, 0, idx=TAB2, tab1=TAB1, tab2=TAB2))
if __name__ == "__main__": unittest.main()
