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
IDX[0], IDX[1], IDX[2], IDX[3], IDX[4], IDX[5], IDX[6], IDX[7] = 0, 63, 64, 127, 128, 191, 192, 255
TAB1 = [(i * 3 + 7) & 0xFF for i in range(64)]
TAB2 = [(i * 5 + 0x91) & 0xFF for i in range(64)]
def model(mask, z, idx=None, tab1=None, tab2=None):
    idx = IDX if idx is None else idx; tab1 = TAB1 if tab1 is None else tab1; tab2 = TAB2 if tab2 is None else tab2
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append((tab2 if idx[lane] & 64 else tab1)[idx[lane] & 63])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack(out)
BASE = [98, 162, 93, 203, 117, 235]
class MaskedEvex512DestHighTable1LowTable2High(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 93, 203, 117, 235],21,('x',19),75), ([98, 162, 93, 75, 117, 235],21,('x',19),67), ([98, 162, 125, 73, 117, 192],16,('x',16),1), ([98, 2, 5, 207, 117, 255],31,('x',31),255), ([98, 2, 53, 77, 117, 204],25,('x',28),149), ([98, 34, 69, 206, 117, 193],24,('x',17),126), ([98, 130, 13, 74, 117, 192],16,('x',24),226), ([98, 130, 21, 203, 117, 222],19,('x',30),219), ([98, 34, 109, 76, 117, 242],30,('x',18),36), ([98, 130, 37, 79, 117, 243],22,('x',27),183), ([98, 34, 85, 201, 117, 213],26,('x',21),89), ([98, 130, 21, 78, 117, 213],18,('x',29),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2b", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA3),(1,0xA1),(1,0xAA),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(3,0xEB),(3,0x8B),(3,0xAB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x74),(4,0x76),(4,0x7D),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(IDX) | (0xFF << 512), 4: pack(TAB1), 19: pack(TAB2)})
                        m.step(dec(mod, [98, 162, 93, 205, 117, 235] if z else [98, 162, 93, 77, 117, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(TAB1)); self.assertEqual(m.zmm[19], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={31: pack(IDX), 14: pack(TAB1)})
                m.step(dec(mod, [98, 2, 13, 207, 117, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0F0F0F0F0F0F0, 1, idx=IDX, tab1=TAB1, tab2=IDX))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(IDX), 0: pack(TAB1)})
                m.step(dec(mod, [98, 162, 125, 73, 117, 192]))
                self.assertEqual(m.zmm[16], model(0x5555555555555555, 0, idx=IDX, tab1=TAB1, tab2=IDX))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(IDX), 4: pack(TAB1), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 93, 77, 117, 235])); self.assertEqual(m.zmm[21], pack(IDX))
            m = machine(mod, k={5: 0}, zmm={21: pack(IDX), 4: pack(TAB1), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 93, 205, 117, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 63}, zmm={21: pack(IDX), 4: pack(TAB1), 19: pack(TAB2)})
            m.step(dec(mod, [98, 162, 93, 205, 117, 235])); self.assertEqual(m.zmm[21], model(1 << 63, 1))
            m = machine(mod, k={5: (1 << 64) - 1}, zmm={21: pack(IDX), 4: pack(TAB1)})
            m.step(dec(mod, [98, 162, 93, 77, 117, 237])); self.assertEqual(m.zmm[21], model((1 << 64) - 1, 0, tab2=IDX))
if __name__ == "__main__": unittest.main()
