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
TAB2 = [(i * 3 + 7) & 0xFF for i in range(64)]
OLD = [(255 - i) & 0xFF for i in range(64)]
def model(mask, z, idx=None, tab2=None, old=None):
    idx = IDX if idx is None else idx; tab2 = TAB2 if tab2 is None else tab2; old = OLD if old is None else old
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append((tab2 if idx[lane] & 64 else old)[idx[lane] & 63])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 178, 93, 203, 117, 236]
class MaskedEvex512DestLowIndexLowTable2High(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 93, 203, 117, 236],5,('x',20),75), ([98, 178, 93, 75, 117, 236],5,('x',20),67), ([98, 178, 125, 73, 117, 192],0,('x',16),1), ([98, 18, 5, 207, 117, 255],15,('x',31),255), ([98, 18, 53, 77, 117, 204],9,('x',28),149), ([98, 18, 117, 206, 117, 225],12,('x',25),30), ([98, 18, 61, 74, 117, 192],8,('x',24),130), ([98, 146, 21, 203, 117, 222],3,('x',30),219), ([98, 50, 109, 76, 117, 242],14,('x',18),36), ([98, 146, 13, 79, 117, 243],6,('x',27),231), ([98, 50, 85, 201, 117, 213],10,('x',21),89), ([98, 146, 37, 78, 117, 213],2,('x',29),182)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2b", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xE2),(1,0xF3),(1,0xF1),(2,0xDD),(2,0x5C),(2,0x5F),(2,0x59),(3,0xAB),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x74),(4,0x76),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 4: pack(IDX), 20: pack(TAB2)})
                        m.step(dec(mod, [98, 178, 93, 205, 117, 236] if z else [98, 178, 93, 77, 117, 236]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(IDX)); self.assertEqual(m.zmm[20], pack(TAB2))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={15: pack(IDX)})
                m.step(dec(mod, [98, 18, 5, 207, 117, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0F0F0F0F0F0F0, 1, idx=IDX, tab2=[0]*64, old=IDX))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD)})
                m.step(dec(mod, [98, 178, 125, 73, 117, 192]))
                self.assertEqual(m.zmm[0], model(0x5555555555555555, 0, idx=OLD, tab2=[0]*64, old=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(IDX), 20: pack(TAB2)})
            m.step(dec(mod, [98, 178, 93, 77, 117, 236])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(IDX), 20: pack(TAB2)})
            m.step(dec(mod, [98, 178, 93, 205, 117, 236])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 63}, zmm={5: pack(OLD), 4: pack(IDX), 20: pack(TAB2)})
            m.step(dec(mod, [98, 178, 93, 205, 117, 236])); self.assertEqual(m.zmm[5], model(1 << 63, 1))
            m = machine(mod, k={5: (1 << 64) - 1}, zmm={5: pack(OLD), 4: pack(IDX), 20: pack(OLD)})
            m.step(dec(mod, [98, 178, 93, 77, 117, 236])); self.assertEqual(m.zmm[5], model((1 << 64) - 1, 0, tab2=OLD))
if __name__ == "__main__": unittest.main()
