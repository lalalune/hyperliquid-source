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
IDX = [(31 - i) | (0xFFE0 if i % 3 == 0 else 0) for i in range(32)]
TABLE = [0x1000 + 0x101 * i for i in range(32)]
OLD = [0xA500 + i for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            out.append(TABLE[IDX[lane] & 31])
        else:
            out.append(0 if z else OLD[lane])
    return packw(out)
BASE = [98, 162, 205, 195, 141, 236]
class MaskedReg512DestHighIndexHighTableHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 205, 195, 141, 236],21,20,363), ([98, 162, 205, 67, 141, 236],21,20,355), ([98, 162, 253, 65, 141, 192],16,16,257), ([98, 2, 133, 199, 141, 255],31,31,511), ([98, 2, 173, 69, 141, 200],25,24,421), ([98, 2, 197, 194, 141, 193],24,25,378), ([98, 162, 237, 70, 141, 206],17,22,294), ([98, 34, 149, 196, 141, 247],30,23,476), ([98, 130, 189, 71, 141, 255],23,31,391), ([98, 34, 165, 193, 141, 225],28,17,441), ([98, 162, 173, 67, 141, 211],18,19,419), ([98, 34, 237, 197, 141, 221],27,21,301)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), ("x", b), 32, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA3),(1,0xA1),(1,0xA0),(1,0xA6),(1,0xAA),(2,0x4D),(2,0xCC),(2,0xC9),(2,0xCE),(2,0xCF),(3,0x83),(3,0xA3),(3,0xD3),(3,0xCB),(3,0xC0),(4,0x8C),(4,0x8E),(5,0x6C),(5,0xAC),(5,0x2C)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={21: packw(OLD), 22: packw(IDX), 20: packw(TABLE)})
                        m.step(dec(mod, [98, 162, 205, 195, 141, 236] if z else [98, 162, 205, 67, 141, 236]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[22], packw(IDX))
                        self.assertEqual(m.zmm[20], packw(TABLE))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: packw(OLD), 30: packw(IDX), 29: packw(TABLE)})
                m.step(dec(mod, [98, 2, 141, 199, 141, 253])); self.assertEqual(m.zmm[31], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: packw(OLD), 17: packw(IDX), 18: packw(TABLE)})
                m.step(dec(mod, [98, 162, 245, 65, 141, 194]))
                exp = packw([TABLE[IDX[i] & 31] if i % 2 == 0 else OLD[i] for i in range(32)])
                self.assertEqual(m.zmm[16], exp)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={21: packw(OLD), 22: packw(IDX), 20: packw(TABLE)})
            m.step(dec(mod, [98, 162, 205, 67, 141, 236])); self.assertEqual(m.zmm[21], packw(OLD))
            m = machine(mod, k={3: 0}, zmm={21: packw(OLD), 22: packw(IDX), 20: packw(TABLE)})
            m.step(dec(mod, [98, 162, 205, 195, 141, 236])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={3: 1<<31}, zmm={21: packw(OLD), 22: packw(IDX), 20: packw(TABLE)})
            m.step(dec(mod, [98, 162, 205, 195, 141, 236]))
            self.assertEqual(m.zmm[21], model(1<<31, 1))
            self.assertEqual(m.zmm[21] >> (16*31), TABLE[IDX[31] & 31])
if __name__ == "__main__": unittest.main()
