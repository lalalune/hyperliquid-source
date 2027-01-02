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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
DATA = [(i * 37 + 11) & 0xFF for i in range(64)]
CTRL = [((i * 29 + 7) & 0xFF) for i in range(64)]
CTRL[0], CTRL[1], CTRL[2], CTRL[3], CTRL[4], CTRL[5], CTRL[6], CTRL[7] = 0, 15, 16, 0x7F, 0x80, 0xFF, 0x8F, 0x70
CTRL[16], CTRL[17], CTRL[32], CTRL[48], CTRL[63] = 0x0F, 0x80, 0x00, 0x7F, 0xFF
OLD = [(0xC0 + i) & 0xFF for i in range(64)]
def model(mask, z, data=None, ctrl=None, old=None):
    data = DATA if data is None else data; ctrl = CTRL if ctrl is None else ctrl; old = OLD if old is None else old
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            c = ctrl[lane]
            out.append(0 if c & 0x80 else data[(lane & ~15) | (c & 15)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 93, 203, 0, 235]
class MaskedEvex512DestHighDataLowControlHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 93, 203, 0, 235],21,('x',19),75), ([98, 162, 93, 75, 0, 235],21,('x',19),67), ([98, 162, 125, 73, 0, 192],16,('x',16),1), ([98, 2, 5, 207, 0, 255],31,('x',31),255), ([98, 2, 69, 78, 0, 192],24,('x',24),118), ([98, 130, 53, 205, 0, 204],17,('x',28),157), ([98, 34, 13, 74, 0, 225],28,('x',17),226), ([98, 130, 109, 204, 0, 222],19,('x',30),44), ([98, 34, 37, 206, 0, 242],30,('x',18),190), ([98, 130, 77, 79, 0, 209],18,('x',25),103), ([98, 34, 45, 201, 0, 204],25,('x',20),169), ([98, 130, 21, 75, 0, 229],20,('x',29),211)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufb", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA3),(1,0xA1),(1,0xAA),(1,0xA6),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(3,0xEB),(3,0x8B),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x01),(4,0x77),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(OLD) | (0xFF << 512), 4: pack(DATA), 19: pack(CTRL)})
                        m.step(dec(mod, [98, 162, 93, 205, 0, 235] if z else [98, 162, 93, 77, 0, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[19], pack(CTRL))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={31: pack(OLD), 15: pack(DATA)})
                m.step(dec(mod, [98, 2, 5, 207, 0, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0F0F0F0F0F0F0, 1, ctrl=OLD))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(OLD), 0: pack(DATA)})
                m.step(dec(mod, [98, 162, 125, 73, 0, 192]))
                self.assertEqual(m.zmm[16], model(0x5555555555555555, 0, ctrl=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(CTRL)})
            m.step(dec(mod, [98, 162, 93, 77, 0, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(CTRL)})
            m.step(dec(mod, [98, 162, 93, 205, 0, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 63}, zmm={21: pack(OLD), 4: pack(DATA), 19: pack(CTRL)})
            m.step(dec(mod, [98, 162, 93, 205, 0, 235])); self.assertEqual(m.zmm[21], model(1 << 63, 1))
            m = machine(mod, k={5: (1 << 64) - 1}, zmm={21: pack(OLD), 4: pack(DATA)})
            m.step(dec(mod, [98, 162, 93, 77, 0, 237])); self.assertEqual(m.zmm[21], model((1 << 64) - 1, 0, ctrl=OLD))
if __name__ == "__main__": unittest.main()
