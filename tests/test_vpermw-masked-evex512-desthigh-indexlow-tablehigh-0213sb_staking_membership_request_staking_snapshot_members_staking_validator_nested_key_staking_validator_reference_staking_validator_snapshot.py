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
BASE = [98, 162, 213, 203, 141, 236]
class MaskedReg512DestHighIndexLowTableHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 213, 203, 141, 236],21,20,91), ([98, 162, 213, 75, 141, 236],21,20,83), ([98, 162, 253, 73, 141, 192],16,16,1), ([98, 2, 133, 207, 141, 255],31,31,255), ([98, 2, 181, 77, 141, 200],25,24,149), ([98, 2, 189, 202, 141, 193],24,25,138), ([98, 162, 245, 78, 141, 206],17,22,22), ([98, 34, 141, 204, 141, 247],30,23,236), ([98, 130, 197, 79, 141, 255],23,31,119), ([98, 34, 157, 201, 141, 225],28,17,201), ([98, 162, 173, 75, 141, 211],18,19,163), ([98, 34, 237, 205, 141, 221],27,21,45)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), ("x", b), 32, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA0),(1,0xA1),(1,0xA3),(2,0x55),(2,0xD1),(2,0xD4),(2,0xD6),(3,0xC8),(3,0xDB),(3,0x8B),(3,0x9B),(3,0xEB),(3,0xC3),(4,0x8C),(4,0x8E),(5,0x6C),(5,0xAC),(5,0x2C)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={21: packw(OLD), 5: packw(IDX), 20: packw(TABLE)})
                        m.step(dec(mod, [98, 162, 213, 203, 141, 236] if z else [98, 162, 213, 75, 141, 236]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[5], packw(IDX))
                        self.assertEqual(m.zmm[20], packw(TABLE))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: packw(OLD), 15: packw(IDX), 30: packw(TABLE)})
                m.step(dec(mod, [98, 2, 133, 207, 141, 254])); self.assertEqual(m.zmm[31], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: packw(OLD), 0: packw(IDX), 17: packw(TABLE)})
                m.step(dec(mod, [98, 162, 253, 73, 141, 193]))
                exp = packw([TABLE[IDX[i] & 31] if i % 2 == 0 else OLD[i] for i in range(32)])
                self.assertEqual(m.zmm[16], exp)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={21: packw(OLD), 5: packw(IDX), 20: packw(TABLE)})
            m.step(dec(mod, [98, 162, 213, 75, 141, 236])); self.assertEqual(m.zmm[21], packw(OLD))
            m = machine(mod, k={3: 0}, zmm={21: packw(OLD), 5: packw(IDX), 20: packw(TABLE)})
            m.step(dec(mod, [98, 162, 213, 203, 141, 236])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={3: 1<<31}, zmm={21: packw(OLD), 5: packw(IDX), 20: packw(TABLE)})
            m.step(dec(mod, [98, 162, 213, 203, 141, 236]))
            self.assertEqual(m.zmm[21], model(1<<31, 1))
            self.assertEqual(m.zmm[21] >> (16*31), TABLE[IDX[31] & 31])
if __name__ == "__main__": unittest.main()
