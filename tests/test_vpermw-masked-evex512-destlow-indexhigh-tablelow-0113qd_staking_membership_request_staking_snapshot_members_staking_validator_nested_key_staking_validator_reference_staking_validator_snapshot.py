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
BASE = [98, 242, 213, 195, 141, 236]
class MaskedReg512DestLowIndexHighTableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 213, 195, 141, 236],5,4,347), ([98, 242, 213, 67, 141, 236],5,4,339), ([98, 242, 253, 65, 141, 192],0,0,257), ([98, 82, 133, 199, 141, 255],15,15,511), ([98, 82, 181, 69, 141, 200],9,8,405), ([98, 82, 189, 194, 141, 193],8,9,394), ([98, 242, 245, 70, 141, 206],1,6,278), ([98, 114, 141, 196, 141, 247],14,7,492), ([98, 210, 197, 71, 141, 255],7,15,375), ([98, 114, 157, 193, 141, 225],12,1,457), ([98, 114, 237, 67, 141, 211],10,3,291), ([98, 242, 165, 197, 141, 213],2,5,445)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), ("x", b), 32, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xF1),(1,0xF3),(1,0xFA),(2,0x55),(2,0xD1),(2,0xD4),(2,0xD6),(3,0x83),(3,0xA3),(3,0xE3),(3,0xD3),(3,0xCB),(3,0xC0),(4,0x8C),(4,0x8E),(5,0x6C),(5,0xAC),(5,0x2C)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={5: packw(OLD), 21: packw(IDX), 4: packw(TABLE)})
                        m.step(dec(mod, [98, 242, 213, 195, 141, 236] if z else [98, 242, 213, 67, 141, 236]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[21], packw(IDX))
                        self.assertEqual(m.zmm[4], packw(TABLE))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: packw(OLD), 31: packw(IDX), 15: packw(OLD)})
                m.zmm[15] = packw(TABLE); m.xmm[15] = packw(TABLE) & ((1 << 128) - 1)
                m.step(dec(mod, [98, 82, 133, 199, 141, 255])); self.assertEqual(m.zmm[15], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: packw(OLD), 16: packw(IDX), 1: packw(TABLE)})
                m.step(dec(mod, [98, 242, 253, 65, 141, 193]))
                exp = packw([TABLE[IDX[i] & 31] if i % 2 == 0 else OLD[i] for i in range(32)])
                self.assertEqual(m.zmm[0], exp)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={5: packw(OLD), 21: packw(IDX), 4: packw(TABLE)})
            m.step(dec(mod, [98, 242, 213, 67, 141, 236])); self.assertEqual(m.zmm[5], packw(OLD))
            m = machine(mod, k={3: 0}, zmm={5: packw(OLD), 21: packw(IDX), 4: packw(TABLE)})
            m.step(dec(mod, [98, 242, 213, 195, 141, 236])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={3: 1<<31}, zmm={5: packw(OLD), 21: packw(IDX), 4: packw(TABLE)})
            m.step(dec(mod, [98, 242, 213, 195, 141, 236]))
            self.assertEqual(m.zmm[5], model(1<<31, 1))
            self.assertEqual(m.zmm[5] >> (16*31), TABLE[IDX[31] & 31])
if __name__ == "__main__": unittest.main()
