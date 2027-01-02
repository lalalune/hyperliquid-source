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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
IDX = [(i * 37 + 11) & 0xFFFF for i in range(32)]
IDX[0], IDX[1], IDX[2], IDX[3], IDX[4], IDX[5], IDX[6], IDX[7] = 0, 31, 32, 63, 64, 95, 0xFFE0, 0xFFFF
TAB1 = [(0x1000 + i * 3 + 7) & 0xFFFF for i in range(32)]
TAB2 = [(0x2000 + i * 5 + 9) & 0xFFFF for i in range(32)]
def model(mask, z, idx=None, tab1=None, tab2=None):
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append((tab2 if idx[lane] & 32 else tab1)[idx[lane] & 31])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack(out)
BASE = [98, 162, 221, 203, 117, 235]
class MaskedEvex512DestHighTable1LowTable2High(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 221, 203, 117, 235],21,('x',19),75), ([98, 162, 253, 73, 117, 192],16,('x',16),1), ([98, 2, 133, 207, 117, 255],31,('x',31),255), ([98, 2, 181, 77, 117, 204],25,('x',28),149), ([98, 2, 141, 202, 117, 192],24,('x',24),234), ([98, 162, 245, 78, 117, 206],17,('x',22),22), ([98, 34, 197, 204, 117, 241],30,('x',17),124), ([98, 130, 149, 75, 117, 214],18,('x',30),211), ([98, 34, 237, 207, 117, 226],28,('x',18),47), ([98, 130, 165, 73, 117, 227],20,('x',27),177), ([98, 162, 213, 205, 117, 253],23,('x',21),93), ([98, 2, 173, 78, 117, 210],26,('x',26),166)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA1),(1,0xA3),(1,0xAA),(1,0xA6),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xC3),(3,0xDB),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xC8),(4,0x76),(4,0x77),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0xF0F0F0F0, 0x0F0F0F0F, 0xCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(IDX) | (0xFF << 512), 4: pack(TAB1), 19: pack(TAB2)})
                        m.step(dec(mod, [98, 162, 221, 205, 117, 235] if z else [98, 162, 221, 77, 117, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(TAB1)); self.assertEqual(m.zmm[19], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0F0F0}, zmm={31: pack(IDX), 14: pack(TAB1)})
                m.step(dec(mod, [98, 2, 141, 207, 117, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0F0F0, 1, idx=IDX, tab1=TAB1, tab2=IDX))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(IDX), 1: pack(TAB1)})
                m.step(dec(mod, [98, 162, 245, 73, 117, 192]))
                self.assertEqual(m.zmm[16], model(0x55555555, 0, idx=IDX, tab1=TAB1, tab2=IDX))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(IDX), 4: pack(TAB1), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 221, 77, 117, 235])); self.assertEqual(m.zmm[21], pack(IDX))
            m = machine(mod, k={5: 0}, zmm={21: pack(IDX), 4: pack(TAB1), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 221, 205, 117, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 31}, zmm={21: pack(IDX), 4: pack(TAB1), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 221, 205, 117, 235])); self.assertEqual(m.zmm[21], model(1 << 31, 1))
            m = machine(mod, k={5: 0xFFFFFFFF}, zmm={21: pack(IDX), 4: pack(TAB1)})
            m.step(dec(mod, [98, 162, 221, 77, 117, 237])); self.assertEqual(m.zmm[21], model(0xFFFFFFFF, 0, tab2=IDX))
if __name__ == "__main__": unittest.main()
