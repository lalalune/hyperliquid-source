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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
OLD = [(0xA500000000000000 + i * 7 + 1) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
DATA = [(0x0001000100010001 * (i + 1) + 0x8000000000000000) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
DATA[0], DATA[1], DATA[2], DATA[3] = 1, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x123456789ABCDEF0
COUNT = [0, 1, 63, 64, 65, 128, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]
def model(mask, z, old=None, data=None, count=None):
    old = OLD if old is None else old; data = DATA if data is None else data; count = COUNT if count is None else count
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(0 if count[lane] > 63 else (data[lane] << count[lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 242, 221, 203, 71, 235]
class MaskedEvex512DestLowDataLowCountLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 221, 203, 71, 235],5,('x',3),75), ([98, 242, 221, 75, 71, 235],5,('x',3),67), ([98, 242, 253, 73, 71, 192],0,('x',0),1), ([98, 82, 133, 207, 71, 255],15,('x',15),255), ([98, 82, 181, 77, 71, 204],9,('x',12),149), ([98, 82, 197, 206, 71, 225],12,('x',9),126), ([98, 82, 141, 74, 71, 192],8,('x',8),226), ([98, 210, 149, 203, 71, 222],3,('x',14),219), ([98, 114, 237, 76, 71, 242],14,('x',2),36), ([98, 210, 165, 79, 71, 243],6,('x',11),183), ([98, 114, 213, 201, 71, 213],10,('x',5),89), ([98, 210, 149, 78, 71, 213],2,('x',13),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsllvq", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(3,0xEB),(3,0xAB),(3,0x8B),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x46),(4,0x45),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0xF0, 0x0F, 0xCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 4: pack(DATA), 3: pack(COUNT)})
                        m.step(dec(mod, [98, 242, 221, 205, 71, 235] if z else [98, 242, 221, 77, 71, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[3], pack(COUNT))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 14: pack(DATA)})
                m.step(dec(mod, [98, 82, 141, 207, 71, 255]))
                self.assertEqual(m.zmm[15], model(0xF0, 1, old=OLD, data=DATA, count=OLD))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 1: pack(COUNT)})
                m.step(dec(mod, [98, 242, 253, 73, 71, 193]))
                self.assertEqual(m.zmm[0], model(0x55, 0, old=OLD, data=OLD, count=COUNT))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 77, 71, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 205, 71, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 0xFF}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 77, 71, 235]))
            lanes = [(m.zmm[5] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[0], DATA[0]); self.assertEqual(lanes[1], 0xFFFFFFFFFFFFFFFE)
            self.assertEqual(lanes[2], 0); self.assertEqual(lanes[3], 0)
            self.assertEqual(lanes[4], 0); self.assertEqual(lanes[7], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 205, 71, 235])); self.assertEqual(m.zmm[5], model(1 << 7, 1))
            m = machine(mod, k={5: 0xFF}, zmm={5: pack(OLD), 4: pack(DATA)})
            m.step(dec(mod, [98, 242, 221, 77, 71, 237])); self.assertEqual(m.zmm[5], model(0xFF, 0, count=OLD))
if __name__ == "__main__": unittest.main()
