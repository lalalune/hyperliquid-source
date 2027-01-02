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
DATA = [0x80000000, 0xFFFFFFFF, 0x7FFFFFFF, 0x40000000, 0xC0000000, 0x12345678, 0x87654321, 0, 1, 0xFFFFFFFE, 0x55555555, 0xAAAAAAAA, 0x00010000, 0xFFFF0000, 0x7FFF0000, 0x80000001]
COUNT = [0, 1, 31, 32, 33, 4, 8, 0, 1, 31, 32, 100, 16, 15, 0xFFFFFFFF, 30]
OLD = [0xA5000000 + i * 7 for i in range(16)]
def model(mask, z, data=None, count=None, old=None):
    data = DATA if data is None else data; count = COUNT if count is None else count; old = OLD if old is None else old
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            s = data[lane] - (1 << 32) if data[lane] >> 31 else data[lane]
            c = count[lane]
            out.append(((s >> c) & 0xFFFFFFFF) if c <= 31 else (0xFFFFFFFF if s < 0 else 0))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 93, 195, 70, 235]
class MaskedEvex512DestHighDataHighCountHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 93, 195, 70, 235],21,('x',19),331), ([98, 162, 93, 67, 70, 235],21,('x',19),323), ([98, 162, 125, 65, 70, 192],16,('x',16),257), ([98, 2, 5, 199, 70, 255],31,('x',31),511), ([98, 2, 61, 69, 70, 202],25,('x',26),389), ([98, 2, 21, 196, 70, 244],30,('x',28),476), ([98, 162, 109, 70, 70, 206],17,('x',22),294), ([98, 130, 77, 71, 70, 255],23,('x',31),359), ([98, 34, 37, 193, 70, 225],28,('x',17),441), ([98, 2, 101, 67, 70, 209],26,('x',25),307), ([98, 162, 13, 197, 70, 213],18,('x',21),493), ([98, 34, 5, 66, 70, 192],24,('x',16),498)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsravd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA3),(1,0xA1),(1,0xA0),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(2,0x5F),(3,0xD3),(3,0xCB),(3,0xE3),(3,0xA3),(3,0x83),(3,0xC0),(4,0x45),(4,0x47),(5,0x6B),(5,0xAB),(5,0x2B)]:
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
                        m.step(dec(mod, [98, 162, 93, 197, 70, 235] if z else [98, 162, 93, 69, 70, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(DATA)); self.assertEqual(m.zmm[19], pack(COUNT))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 30: pack(DATA)})
                m.step(dec(mod, [98, 2, 13, 199, 70, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0, 1, count=OLD))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 17: pack(COUNT)})
                m.step(dec(mod, [98, 162, 125, 65, 70, 193]))
                self.assertEqual(m.zmm[16], model(0x5555, 0, data=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 20: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 93, 69, 70, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 20: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 93, 197, 70, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={21: pack(OLD), 20: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 93, 197, 70, 235])); self.assertEqual(m.zmm[21], model(1 << 15, 1))
            m = machine(mod, k={5: 0xFFFF}, zmm={21: pack(DATA), 19: pack(COUNT)})
            m.step(dec(mod, [98, 162, 85, 69, 70, 235])); self.assertEqual(m.zmm[21], model(0xFFFF, 0, old=DATA))
if __name__ == "__main__": unittest.main()
