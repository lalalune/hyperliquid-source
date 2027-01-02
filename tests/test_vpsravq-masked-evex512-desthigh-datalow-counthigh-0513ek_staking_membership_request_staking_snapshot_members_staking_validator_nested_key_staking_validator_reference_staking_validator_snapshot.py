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
DATA = [0, 1, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000001, 0xFFFF000000000000, 0x0123456789ABCDEF]
DATA2 = [0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0xFF00FF00FF00FF00, 0x00FF00FF00FF00FF]
COUNT = [0, 1, 63, 64, 63, 1, 16, 0xFFFFFFFFFFFFFFFF]
OLD = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888]
def model(mask, z, data=None, count=None, old=None):
    data = DATA if data is None else data; count = COUNT if count is None else count; old = OLD if old is None else old
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sg = data[lane] - (1 << 64) if data[lane] >> 63 else data[lane]
            out.append((0xFFFFFFFFFFFFFFFF if sg < 0 else 0) if count[lane] >= 64 else (sg >> count[lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 221, 203, 70, 235]
class MaskedEvex512DestHighDataLowCountHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 221, 203, 70, 235],21,('x',19),75), ([98, 162, 221, 75, 70, 235],21,('x',19),67), ([98, 162, 253, 73, 70, 192],16,('x',16),1), ([98, 2, 133, 207, 70, 255],31,('x',31),255), ([98, 2, 181, 77, 70, 201],25,('x',25),149), ([98, 130, 141, 206, 70, 214],18,('x',30),238), ([98, 2, 141, 74, 70, 192],24,('x',24),226), ([98, 162, 149, 203, 70, 222],19,('x',22),219), ([98, 34, 237, 76, 70, 242],30,('x',18),36), ([98, 130, 165, 79, 70, 243],22,('x',27),183), ([98, 34, 213, 201, 70, 213],26,('x',21),89), ([98, 130, 149, 78, 70, 205],17,('x',29),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsravq", ("x", a), b, 8, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA3),(1,0xA1),(1,0xA0),(1,0xAA),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xC3),(3,0xDB),(3,0x8B),(3,0x0B),(3,0xC8),(4,0xFE),(4,0xFF),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0xF0, 0x0F, 0xCC]:
                        m = machine(mod, k={3: mask}, zmm={21: pack(OLD) | (0xFF << 512), 4: pack(DATA), 19: pack(COUNT)})
                        m.step(dec(mod, [98, 162, 221, 203, 70, 235] if z else [98, 162, 221, 75, 70, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[19], pack(COUNT))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack(OLD), 15: pack(DATA2)})
                m.step(dec(mod, [98, 2, 133, 207, 70, 255]))
                self.assertEqual(m.zmm[31], model(0xFF, 1, data=DATA2, count=OLD, old=OLD))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(DATA)})
                m.step(dec(mod, [98, 162, 253, 73, 70, 192]))
                self.assertEqual(m.zmm[16], model(0x55, 0, count=OLD))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack(OLD), 9: pack(DATA2)})
                m.step(dec(mod, [98, 2, 181, 77, 70, 201]))
                self.assertEqual(m.zmm[25], model(0xAA, 0, data=DATA2, count=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0xFF}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 221, 75, 70, 235]))
            lanes = [(m.zmm[21] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[2], 0xFFFFFFFFFFFFFFFF); self.assertEqual(lanes[3], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(lanes[4], 0); self.assertEqual(lanes[7], 0)
            m = machine(mod, k={3: 0}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 221, 75, 70, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 221, 203, 70, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 221, 203, 70, 235])); self.assertEqual(m.zmm[21], model(1 << 7, 1))
if __name__ == "__main__": unittest.main()
