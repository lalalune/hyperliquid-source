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
DATA = [(0x0001000100010001 + i * 0x01010101010101) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
DATA[0], DATA[1], DATA[2], DATA[3], DATA[4], DATA[5] = 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x4000000000000001, 1, 0x123456789ABCDEF0, 0xDEADBEEFCAFEBABE
COUNT = [0, 1, 63, 64, 65, 255, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000]
def model(mask, z, old=None, data=None, count=None):
    old = OLD if old is None else old; data = DATA if data is None else data; count = COUNT if count is None else count
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(0 if count[lane] > 63 else (data[lane] << count[lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 242, 221, 195, 71, 235]
class MaskedEvex512DestLowDataHighCountLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 221, 195, 71, 235],5,('x',3),331), ([98, 242, 221, 67, 71, 235],5,('x',3),323), ([98, 242, 253, 65, 71, 192],0,('x',0),257), ([98, 82, 133, 199, 71, 255],15,('x',15),511), ([98, 82, 181, 69, 71, 204],9,('x',12),405), ([98, 82, 197, 198, 71, 225],12,('x',9),382), ([98, 82, 141, 66, 71, 192],8,('x',8),482), ([98, 210, 149, 195, 71, 222],3,('x',14),475), ([98, 114, 237, 68, 71, 242],14,('x',2),292), ([98, 210, 165, 71, 71, 243],6,('x',11),439), ([98, 114, 213, 193, 71, 213],10,('x',5),345), ([98, 210, 149, 70, 71, 213],2,('x',13),470)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsllvq", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xF1),(1,0xF3),(1,0xF0),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xCB),(3,0xD3),(3,0x83),(3,0xA3),(3,0xE3),(3,0xC0),(4,0x46),(4,0x48),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0xF0, 0x0F, 0xCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 20: pack(DATA), 3: pack(COUNT)})
                        m.step(dec(mod, [98, 242, 221, 197, 71, 235] if z else [98, 242, 221, 69, 71, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(DATA)); self.assertEqual(m.zmm[3], pack(COUNT))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(COUNT), 30: pack(DATA)})
                m.step(dec(mod, [98, 82, 141, 199, 71, 255]))
                self.assertEqual(m.zmm[15], model(0xF0, 1, old=COUNT, data=DATA, count=COUNT))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(COUNT), 17: pack(DATA)})
                m.step(dec(mod, [98, 242, 245, 65, 71, 192]))
                self.assertEqual(m.zmm[0], model(0x55, 0, old=COUNT, data=DATA, count=COUNT))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 69, 71, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 197, 71, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 197, 71, 235])); self.assertEqual(m.zmm[5], model(1 << 7, 1))
            m = machine(mod, k={5: 0xFF}, zmm={5: pack(OLD), 20: pack(DATA), 5 + 0: pack(OLD)})
            m.zmm[3] = pack(COUNT); m.xmm[3] = pack(COUNT) & ((1 << 128) - 1)
            m.step(dec(mod, [98, 242, 221, 69, 71, 235])); self.assertEqual(m.zmm[5], model(0xFF, 0))
            # count > 63 lanes (3,4,5,6,7) are zero, count 63 lane 2 shifts fully
            self.assertEqual((m.zmm[5] >> (64 * 3)) & 0xFFFFFFFFFFFFFFFF, 0)
            self.assertEqual((m.zmm[5] >> (64 * 2)) & 0xFFFFFFFFFFFFFFFF, (DATA[2] << 63) & 0xFFFFFFFFFFFFFFFF)
if __name__ == "__main__": unittest.main()
