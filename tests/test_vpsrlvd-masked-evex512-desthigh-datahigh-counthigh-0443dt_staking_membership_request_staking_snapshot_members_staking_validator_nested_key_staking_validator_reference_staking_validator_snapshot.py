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
DATA = [(0x80000000 + i * 0x01010101 + 0x1234567) & 0xFFFFFFFF for i in range(16)]
DATA[0], DATA[1], DATA[2], DATA[3], DATA[4], DATA[5], DATA[6], DATA[7] = 0x80000000, 0xFFFFFFFF, 0x12345678, 0x80000001, 0xDEADBEEF, 1, 0xAAAAAAAA, 0x55555555
COUNT = [0, 1, 31, 32, 33, 0xFFFFFFFF, 16, 7, 8, 15, 30, 2, 3, 4, 5, 6]
OLD = [(0xA5000000 + i * 11 + 3) & 0xFFFFFFFF for i in range(16)]
def model(mask, z, data=None, count=None, old=None):
    data = DATA if data is None else data; count = COUNT if count is None else count; old = OLD if old is None else old
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(0 if count[lane] > 31 else (data[lane] & 0xFFFFFFFF) >> count[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 93, 195, 69, 235]
class MaskedEvex512DestHighDataHighCountHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 93, 195, 69, 235],21,('x',19),331), ([98, 162, 93, 67, 69, 235],21,('x',19),323), ([98, 162, 125, 65, 69, 192],16,('x',16),257), ([98, 2, 5, 199, 69, 255],31,('x',31),511), ([98, 2, 53, 69, 69, 204],25,('x',28),405), ([98, 2, 69, 198, 69, 225],28,('x',25),382), ([98, 2, 13, 66, 69, 192],24,('x',24),482), ([98, 130, 21, 195, 69, 222],19,('x',30),475), ([98, 34, 109, 68, 69, 242],30,('x',18),292), ([98, 130, 37, 71, 69, 243],22,('x',27),439), ([98, 34, 85, 193, 69, 213],26,('x',21),345), ([98, 130, 21, 70, 69, 213],18,('x',29),470)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA1),(1,0xA0),(1,0xA3),(1,0xAA),(1,0xA6),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(3,0x83),(3,0xA3),(3,0xE3),(3,0xD3),(3,0xCB),(3,0xC0),(4,0x44),(4,0x46),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(OLD) | (0xFF << 512), 20: pack(DATA), 19: pack(COUNT)})
                        m.step(dec(mod, [98, 162, 93, 197, 69, 235] if z else [98, 162, 93, 69, 69, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(DATA)); self.assertEqual(m.zmm[19], pack(COUNT))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 30: pack(DATA)})
                m.step(dec(mod, [98, 2, 13, 199, 69, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0, 1, data=DATA, count=OLD, old=OLD))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 17: pack(COUNT)})
                m.step(dec(mod, [98, 162, 125, 65, 69, 193]))
                self.assertEqual(m.zmm[16], model(0x5555, 0, data=OLD, count=COUNT, old=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 20: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 93, 69, 69, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 20: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 93, 197, 69, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={21: pack(OLD), 20: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 93, 197, 69, 235])); self.assertEqual(m.zmm[21], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={21: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 85, 69, 69, 235])); self.assertEqual(m.zmm[21], model(0xFFFF, 0, data=DATA, count=COUNT, old=DATA))
if __name__ == "__main__": unittest.main()
