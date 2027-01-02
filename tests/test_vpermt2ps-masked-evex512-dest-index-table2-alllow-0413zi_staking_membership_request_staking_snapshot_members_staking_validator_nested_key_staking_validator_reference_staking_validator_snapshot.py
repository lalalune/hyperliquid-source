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
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((tab2 if idx[lane] & 16 else tab1)[idx[lane] & 15])
        elif z: out.append(0)
        else: out.append(tab1[lane])
    return pack(out)
BASE = [98, 242, 109, 203, 127, 235]
class MaskedEvex512DestIndexTable2AllLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 109, 203, 127, 235],5,('x',3),43), ([98, 242, 109, 75, 127, 235],5,('x',3),35), ([98, 242, 125, 73, 127, 192],0,('x',0),1), ([98, 82, 5, 207, 127, 255],15,('x',15),255), ([98, 82, 85, 77, 127, 204],9,('x',12),85), ([98, 82, 69, 206, 127, 225],12,('x',9),126), ([98, 82, 61, 74, 127, 192],8,('x',8),130), ([98, 210, 53, 203, 127, 222],3,('x',14),155), ([98, 114, 61, 76, 127, 242],14,('x',2),132), ([98, 210, 45, 79, 127, 243],6,('x',11),167), ([98, 114, 117, 201, 127, 213],10,('x',5),25), ([98, 210, 21, 78, 127, 213],2,('x',13),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2ps", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(2,0xED),(2,0x69),(2,0x6C),(2,0x6F),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x77),(4,0x7D),(4,0x76),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(TAB1) | (0xFF << 512), 2: pack(IDX), 3: pack(TAB2)})
                        m.step(dec(mod, [98, 242, 109, 205, 127, 235] if z else [98, 242, 109, 77, 127, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[2], pack(IDX)); self.assertEqual(m.zmm[3], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0}, zmm={15: pack(TAB1), 14: pack(IDX)})
                m.step(dec(mod, [98, 82, 13, 207, 127, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0, 1, idx=IDX, tab1=TAB1, tab2=TAB1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(TAB1), 3: pack(TAB2)})
                m.step(dec(mod, [98, 242, 125, 73, 127, 195]))
                self.assertEqual(m.zmm[0], model(0x5555, 0, idx=TAB1, tab1=TAB1, tab2=TAB2))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(TAB1), 2: pack(IDX), 3: pack(TAB2)})
            m.step(dec(mod, [98, 242, 109, 77, 127, 235])); self.assertEqual(m.zmm[5], pack(TAB1))
            m = machine(mod, k={5: 0}, zmm={5: pack(TAB1), 2: pack(IDX), 3: pack(TAB2)})
            m.step(dec(mod, [98, 242, 109, 205, 127, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={5: pack(TAB1), 2: pack(IDX), 3: pack(TAB2)})
            m.step(dec(mod, [98, 242, 109, 205, 127, 235])); self.assertEqual(m.zmm[5], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={5: pack(TAB1), 2: pack(IDX)})
            m.step(dec(mod, [98, 242, 109, 77, 127, 237])); self.assertEqual(m.zmm[5], model(0xFFFF, 0, tab2=TAB1))
if __name__ == "__main__": unittest.main()
