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
DATA = [0x80000000, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF, 1, 0, 0x7FFFFFFF, 0xAAAAAAAA] + [(0x11111111 * (i + 1)) & 0xFFFFFFFF for i in range(8)]
CNT = [0, 1, 31, 32, 33, 0xFFFFFFFF, 16, 8, 2, 30, 32, 0, 31, 17, 100, 4]
def model(mask, z, old=None, data=None, cnt=None):
    old = OLD if old is None else old; data = DATA if data is None else data; cnt = CNT if cnt is None else cnt
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(0 if cnt[lane] > 31 else data[lane] >> cnt[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 93, 203, 69, 235]
class MaskedEvex512DestHighDataLowCountHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 93, 203, 69, 235],21,('x',19),75), ([98, 162, 93, 75, 69, 235],21,('x',19),67), ([98, 162, 125, 73, 69, 192],16,('x',16),1), ([98, 2, 5, 207, 69, 255],31,('x',31),255), ([98, 2, 53, 77, 69, 196],24,('x',28),149), ([98, 2, 69, 206, 69, 225],28,('x',25),126), ([98, 130, 13, 74, 69, 200],17,('x',24),226), ([98, 130, 21, 203, 69, 222],19,('x',30),219), ([98, 34, 109, 76, 69, 242],30,('x',18),36), ([98, 130, 37, 79, 69, 243],22,('x',27),183), ([98, 34, 85, 201, 69, 213],26,('x',21),89), ([98, 130, 21, 78, 69, 213],18,('x',29),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF2),(1,0xA3),(1,0xA1),(1,0xA0),(1,0xAA),(1,0xA6),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(2,0x5F),(3,0xEB),(3,0xAB),(3,0x8B),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x44),(4,0x46),(4,0x75),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(OLD) | (0xFF << 512), 4: pack(DATA), 19: pack(CNT)})
                        m.step(dec(mod, [98, 162, 93, 205, 69, 235] if z else [98, 162, 93, 77, 69, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[19], pack(CNT))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(CNT), 14: pack(DATA)})
                m.step(dec(mod, [98, 2, 13, 207, 69, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0, 1, old=CNT))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(DATA)})
                m.step(dec(mod, [98, 162, 125, 73, 69, 192]))
                self.assertEqual(m.zmm[16], model(0x5555, 0, cnt=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(CNT)})
            m.step(dec(mod, [98, 162, 93, 77, 69, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(CNT)})
            m.step(dec(mod, [98, 162, 93, 205, 69, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(CNT)})
            m.step(dec(mod, [98, 162, 93, 205, 69, 235])); self.assertEqual(m.zmm[21], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={21: pack(CNT), 4: pack(DATA)})
            m.step(dec(mod, [98, 162, 93, 77, 69, 237])); self.assertEqual(m.zmm[21], model(0xFFFF, 0, old=CNT))
if __name__ == "__main__": unittest.main()
