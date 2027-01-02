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
DATA = [0x80000000, 0xFFFFFFFF, 0xFFFFFFFE, 0x80000001, 0x7FFFFFFF, 0x40000000, 0xC0000000, 0x12345678, 0x87654321, 0, 1, 0xFFFFFF00, 0x00FF00FF, 0xF0F0F0F0, 0x0F0F0F0F, 0xDEADBEEF]
COUNT = [0, 1, 31, 32, 33, 100, 0xFFFFFFFF, 2, 7, 15, 16, 30, 31, 32, 0, 8]
OLD = [0xA0000000 + i * 0x111111 for i in range(16)]
def model(mask, z, data=None, count=None, old=None):
    data = DATA if data is None else data; count = COUNT if count is None else count; old = OLD if old is None else old
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            d = data[lane] - (1 << 32) if data[lane] >> 31 else data[lane]
            out.append((d >> min(count[lane], 31)) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 242, 93, 195, 70, 235]
class MaskedEvex512DestLowDataHighCountLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 93, 195, 70, 235],5,('x',3),331), ([98, 242, 93, 67, 70, 235],5,('x',3),323), ([98, 242, 125, 65, 70, 192],0,('x',0),257), ([98, 82, 5, 199, 70, 255],15,('x',15),511), ([98, 82, 53, 69, 70, 204],9,('x',12),405), ([98, 82, 69, 198, 70, 225],12,('x',9),382), ([98, 82, 13, 66, 70, 192],8,('x',8),482), ([98, 210, 21, 195, 70, 222],3,('x',14),475), ([98, 114, 109, 68, 70, 242],14,('x',2),292), ([98, 210, 37, 71, 70, 243],6,('x',11),439), ([98, 114, 85, 193, 70, 213],10,('x',5),345), ([98, 210, 21, 70, 70, 213],2,('x',13),470)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsravd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(1,0xF0),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(2,0x5F),(3,0x83),(3,0xA3),(3,0xE3),(3,0xD3),(3,0xCB),(3,0xC0),(4,0x45),(4,0x47),(4,0x77),(5,0xAB),(5,0x6B),(5,0x2B)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xF0F0, 0x0F0F, 0xCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 20: pack(DATA), 3: pack(COUNT)})
                        m.step(dec(mod, [98, 242, 93, 197, 70, 235] if z else [98, 242, 93, 69, 70, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(DATA)); self.assertEqual(m.zmm[3], pack(COUNT))
                m = machine(mod, k={7: 0xF0F0}, zmm={15: pack(OLD), 30: pack(DATA)})
                m.step(dec(mod, [98, 82, 13, 199, 70, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0, 1, count=OLD, old=OLD))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 17: pack(DATA)})
                m.step(dec(mod, [98, 242, 117, 65, 70, 192]))
                self.assertEqual(m.zmm[0], model(0x5555, 0, count=OLD, old=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 93, 69, 70, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 93, 197, 70, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 0xFFFF}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 93, 197, 70, 235]))
            lanes = [(m.zmm[5] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], 0x80000000); self.assertEqual(lanes[2], 0xFFFFFFFF)
            self.assertEqual(lanes[3], 0xFFFFFFFF); self.assertEqual(lanes[4], 0)
            self.assertEqual(lanes[5], 0); self.assertEqual(lanes[6], 0xFFFFFFFF)
            self.assertEqual(lanes[9], 0)
            m = machine(mod, k={5: 1 << 15}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 93, 197, 70, 235])); self.assertEqual(m.zmm[5], model(1 << 15, 1))
if __name__ == "__main__": unittest.main()
