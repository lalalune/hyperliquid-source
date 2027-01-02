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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
IDX = [((i * 13 + 5) % 64) | (0xFFC0 if i % 3 == 0 else 0) for i in range(32)]
TABLE = [0x1000 + 0x101 * i for i in range(32)]
OLD = [0xA500 + i for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            sel = IDX[lane] & 63
            out.append((TABLE if sel & 32 else OLD)[sel & 31])
        else:
            out.append(0 if z else OLD[lane])
    return packw(out)
BASE = [98, 242, 213, 195, 117, 235]
class MaskedReg512DestLowIndexHighTable2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 213, 195, 117, 235],5,3,347), ([98, 242, 221, 67, 117, 235],5,3,323), ([98, 242, 253, 65, 117, 192],0,0,257), ([98, 82, 133, 199, 117, 255],15,15,511), ([98, 82, 189, 69, 117, 202],9,10,389), ([98, 114, 181, 194, 117, 199],8,7,410), ([98, 242, 237, 70, 117, 206],1,6,294), ([98, 82, 149, 196, 117, 244],14,12,476), ([98, 210, 205, 71, 117, 255],7,15,359), ([98, 114, 165, 193, 117, 225],12,1,441), ([98, 82, 229, 67, 117, 209],10,9,307), ([98, 242, 141, 197, 117, 213],2,5,493)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), ("x", b), 32, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF0),(1,0xF1),(1,0xF3),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xCB),(3,0xC0),(3,0xD3),(3,0x83),(3,0xA3),(3,0xE3),(4,0x74),(4,0x76),(5,0x6B),(5,0xAB),(5,0x2B)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={5: packw(OLD), 20: packw(IDX), 3: packw(TABLE)})
                        m.step(dec(mod, [98, 242, 221, 195, 117, 235] if z else [98, 242, 221, 67, 117, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], packw(IDX))
                        self.assertEqual(m.zmm[3], packw(TABLE))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: packw(OLD), 30: packw(IDX), 13: packw(TABLE)})
                m.step(dec(mod, [98, 82, 141, 199, 117, 253])); self.assertEqual(m.zmm[15], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: packw(OLD), 17: packw(IDX), 2: packw(TABLE)})
                m.step(dec(mod, [98, 242, 245, 65, 117, 194]))
                exp = packw([(TABLE if IDX[i] & 32 else OLD)[IDX[i] & 31] if i % 2 == 0 else OLD[i] for i in range(32)])
                self.assertEqual(m.zmm[0], exp)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={5: packw(OLD), 20: packw(IDX), 3: packw(TABLE)})
            m.step(dec(mod, [98, 242, 221, 67, 117, 235])); self.assertEqual(m.zmm[5], packw(OLD))
            m = machine(mod, k={3: 0}, zmm={5: packw(OLD), 20: packw(IDX), 3: packw(TABLE)})
            m.step(dec(mod, [98, 242, 221, 195, 117, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={3: 1<<31}, zmm={5: packw(OLD), 20: packw(IDX), 3: packw(TABLE)})
            m.step(dec(mod, [98, 242, 221, 195, 117, 235]))
            self.assertEqual(m.zmm[5], model(1<<31, 1))
            self.assertEqual(m.zmm[5] >> (16*31), (TABLE if IDX[31] & 32 else OLD)[IDX[31] & 31])
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={5: packw(OLD), 21: packw(IDX), 3: packw(TABLE)})
            m.step(dec(mod, [98, 242, 213, 195, 117, 235]))
            self.assertEqual(m.zmm[5], model(0xFFFFFFFF, 1))
            self.assertEqual(m.zmm[21], packw(IDX))
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={3: packw(OLD), 20: packw(IDX)})
            m.step(dec(mod, [98, 242, 221, 195, 117, 219])); self.assertEqual(m.zmm[3], packw([OLD[IDX[i] & 31] for i in range(32)]))
if __name__ == "__main__": unittest.main()
