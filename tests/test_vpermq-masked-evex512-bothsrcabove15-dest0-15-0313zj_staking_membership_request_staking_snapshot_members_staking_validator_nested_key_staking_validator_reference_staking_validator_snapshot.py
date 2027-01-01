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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
INDEX = [7, 0, 6, 1, 5, 2, 4, 3]
TABLE = [1152921504606846976, 1229782938247303441, 1306644371887759906, 1383505805528216371, 1460367239168672836, 1537228672809129301, 1614090106449585766, 1690951540090042231]
OLD = [11529215046068469760, 11529215046068469761, 11529215046068469762, 11529215046068469763, 11529215046068469764, 11529215046068469765, 11529215046068469766, 11529215046068469767]
def model(index, table, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(table[index[lane] & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,245,66,54,210],2,('x',18),274),([98,178,245,194,54,210],2,('x',18),282),([98,178,253,65,54,192],0,('x',16),257),([98,18,133,71,54,255],15,('x',31),503),([98,50,189,67,54,196],8,('x',20),387),([98,146,221,197,54,253],7,('x',29),333),([98,50,157,70,54,203],9,('x',19),454),([98,178,229,68,54,206],1,('x',22),308),([98,18,189,193,54,208],10,('x',24),393)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermq", ("x", a), b, 8, cc, 6))
                base = [98,178,245,66,54,210]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,176),(1,182),(1,186),(2,117),(2,244),(2,246),(2,247),(2,241),(3,64),(3,82),(3,74),(3,2),(3,98),(3,34),(4,53),(4,55),(5,146),(5,18),(5,82)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
                    m.step(dec(mod, [98,178,245,66,54,210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
                    m.step(dec(mod, [98,178,245,194,54,210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(INDEX)})
                m.step(dec(mod, [98,18,133,71,54,255]))
                self.assertEqual(m.zmm[15], model(INDEX, INDEX, OLD, 0xFF, 0))
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(OLD), 16: pack(TABLE)})
                m.step(dec(mod, [98,178,253,65,54,192]))
                self.assertEqual(m.zmm[0], model(TABLE, TABLE, OLD, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # index & 7: 8->0, 15->7, high bits ignored
            idx = [8, 15, (1 << 64) - 8, (1 << 64) - 1, 9, 0xFFFFFFFFFFFFFFFA, 16, 7]
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(idx), 18: pack(TABLE)})
            m.step(dec(mod, [98,178,245,66,54,210]))
            self.assertEqual(m.zmm[2], pack([TABLE[0], TABLE[7], TABLE[0], TABLE[7], TABLE[1], TABLE[2], TABLE[0], TABLE[7]]))
            # identity index reproduces table
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(list(range(8))), 18: pack(TABLE)})
            m.step(dec(mod, [98,178,245,66,54,210])); self.assertEqual(m.zmm[2], pack(TABLE))
            # shuffled index
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98,178,245,66,54,210])); self.assertEqual(m.zmm[2], pack([TABLE[i] for i in INDEX]))
            # mask 0 merges old dest; mask 0 with {z} zeroes
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98,178,245,66,54,210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98,178,245,194,54,210])); self.assertEqual(m.zmm[2], 0)
            # top-lane-only mask
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98,178,245,66,54,210]))
            self.assertEqual(m.zmm[2], pack(OLD[:7] + [TABLE[3]]))
if __name__ == "__main__": unittest.main()
