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
OLD = [(0xA5000000 + i * 7 + 1) & 0xFFFFFFFF for i in range(16)]
DATA = [(0x00010001 * (i + 1) + 0x80000000) & 0xFFFFFFFF for i in range(16)]
DATA[0], DATA[1], DATA[2], DATA[3] = 1, 0xFFFFFFFF, 0x80000000, 0x12345678
SECOND = [0, 1, 0xFFFFFFFF, 2, 0x80000000, 0x7FFFFFFF, 0xFFFFFFFE, 12345, 0xDEADBEEF, 0xFFFFFFFF, 1, 0x12345678, 0x80000000, 0x80000000, 0xFFFFFFF0, 7]
def model(mask, z, old=None, data=None, second=None):
    old = OLD if old is None else old; data = DATA if data is None else data; second = SECOND if second is None else second
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((data[lane] - second[lane]) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 241, 93, 203, 250, 235]
class MaskedEvex512DestLowFirstLowSecondLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 241, 93, 203, 250, 235],5,('x',3),75), ([98, 241, 93, 75, 250, 235],5,('x',3),67), ([98, 241, 125, 73, 250, 192],0,('x',0),1), ([98, 81, 5, 207, 250, 255],15,('x',15),255), ([98, 81, 53, 77, 250, 204],9,('x',12),149), ([98, 81, 69, 206, 250, 225],12,('x',9),126), ([98, 81, 13, 74, 250, 192],8,('x',8),226), ([98, 209, 21, 203, 250, 222],3,('x',14),219), ([98, 113, 109, 76, 250, 242],14,('x',2),36), ([98, 209, 37, 79, 250, 243],6,('x',11),183), ([98, 113, 85, 201, 250, 213],10,('x',5),89), ([98, 209, 21, 78, 250, 213],2,('x',13),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB1),(1,0xE1),(1,0xF3),(1,0xF2),(1,0xA1),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(3,0xEB),(3,0xAB),(3,0x8B),(3,0xDB),(3,0xC3),(3,0xC8),(4,0xFD),(4,0xFF),(4,0xFE),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 4: pack(DATA), 3: pack(SECOND)})
                        m.step(dec(mod, [98, 241, 93, 205, 250, 235] if z else [98, 241, 93, 77, 250, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[3], pack(SECOND))
                m = machine(mod, k={7: 0xF0F0}, zmm={15: pack(OLD), 14: pack(DATA)})
                m.step(dec(mod, [98, 81, 13, 207, 250, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0, 1, old=OLD, data=DATA, second=OLD))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 1: pack(SECOND)})
                m.step(dec(mod, [98, 241, 125, 73, 250, 193]))
                self.assertEqual(m.zmm[0], model(0x5555, 0, old=OLD, data=OLD, second=SECOND))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(SECOND)})
            m.step(dec(mod, [98, 241, 93, 77, 250, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(SECOND)})
            m.step(dec(mod, [98, 241, 93, 205, 250, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 0xFFFF}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(SECOND)})
            m.step(dec(mod, [98, 241, 93, 77, 250, 235]))
            lanes = [(m.zmm[5] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], 1); self.assertEqual(lanes[1], 0xFFFFFFFE)
            self.assertEqual(lanes[2], 0x80000001); self.assertEqual(lanes[3], 0x12345676)
            self.assertEqual(lanes[7], (DATA[7] - 12345) & 0xFFFFFFFF)
            self.assertEqual(lanes[8], (DATA[8] - 0xDEADBEEF) & 0xFFFFFFFF)
            m = machine(mod, k={5: 1 << 15}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(SECOND)})
            m.step(dec(mod, [98, 241, 93, 205, 250, 235])); self.assertEqual(m.zmm[5], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={5: pack(OLD), 4: pack(DATA)})
            m.step(dec(mod, [98, 241, 93, 77, 250, 237])); self.assertEqual(m.zmm[5], model(0xFFFF, 0, second=OLD))
if __name__ == "__main__": unittest.main()
