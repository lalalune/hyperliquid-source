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
IDX = [0, 7, 8, 15, 0xFFFFFFFFFFFFFFF8, 0xFFFFFFFFFFFFFFFF, 3, 0x123456789ABCDEF2]
DATA = [(0x3FF0000000000000 + i * 0x111111111111) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
OLD = [(0xBFF0000000000000 + i * 0x222222222222) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
def model(mask, z, idx=None, data=None, old=None):
    idx = IDX if idx is None else idx; data = DATA if data is None else data; old = OLD if old is None else old
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(data[idx[lane] & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 162, 221, 203, 22, 235]
class MaskedEvex512DestHighIndexLowDataHigh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 221, 203, 22, 235],21,('x',19),75), ([98, 162, 221, 75, 22, 235],21,('x',19),67), ([98, 162, 253, 73, 22, 192],16,('x',16),1), ([98, 2, 133, 207, 22, 255],31,('x',31),255), ([98, 34, 181, 77, 22, 204],25,('x',20),149), ([98, 2, 157, 206, 22, 224],28,('x',24),206), ([98, 2, 189, 74, 22, 192],24,('x',24),130), ([98, 130, 141, 203, 22, 222],19,('x',30),235), ([98, 34, 237, 76, 22, 242],30,('x',18),36), ([98, 130, 165, 79, 22, 243],22,('x',27),183), ([98, 34, 213, 201, 22, 213],26,('x',21),89), ([98, 130, 149, 78, 22, 213],18,('x',29),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermpd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA1),(1,0xA3),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(3,0x8B),(3,0xAB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x17),(4,0x36),(4,0x76),(5,0x2B),(5,0x6B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0xF0, 0x0F, 0xCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(OLD) | (0xFF << 512), 4: pack(IDX), 19: pack(DATA)})
                        m.step(dec(mod, [98, 162, 221, 205, 22, 235] if z else [98, 162, 221, 77, 22, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(IDX)); self.assertEqual(m.zmm[19], pack(DATA))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(DATA), 15: pack(IDX)})
                m.step(dec(mod, [98, 2, 133, 207, 22, 255]))
                self.assertEqual(m.zmm[31], model(0xF0, 1, old=DATA))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(DATA), 0: pack(IDX)})
                m.step(dec(mod, [98, 162, 253, 73, 22, 192]))
                self.assertEqual(m.zmm[16], model(0x55, 0, old=DATA))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 4: pack(IDX), 19: pack(DATA)})
            m.step(dec(mod, [98, 162, 221, 77, 22, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 4: pack(IDX), 19: pack(DATA)})
            m.step(dec(mod, [98, 162, 221, 205, 22, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={21: pack(OLD), 4: pack(IDX), 19: pack(DATA)})
            m.step(dec(mod, [98, 162, 221, 205, 22, 235])); self.assertEqual(m.zmm[21], model(1 << 7, 1))
            m = machine(mod, k={5: 0xFF}, zmm={19: pack(DATA), 4: pack(IDX)})
            m.step(dec(mod, [98, 162, 221, 77, 22, 219])); self.assertEqual(m.zmm[19], model(0xFF, 0, old=DATA))
if __name__ == "__main__": unittest.main()
