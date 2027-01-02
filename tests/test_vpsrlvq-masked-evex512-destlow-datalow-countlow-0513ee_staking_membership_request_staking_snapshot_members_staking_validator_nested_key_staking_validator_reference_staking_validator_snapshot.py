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
DATA = [0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x4000000000000000, 0x123456789ABCDEF0, 0x876543210FEDCBA9, 0, 1]
COUNT = [0, 1, 63, 64, 65, 4, 8, 0xFFFFFFFFFFFFFFFF]
OLD = [0xA500000000000000 + i * 7 for i in range(8)]
def model(mask, z, data=None, count=None, old=None):
    data = DATA if data is None else data; count = COUNT if count is None else count; old = OLD if old is None else old
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            c = count[lane]
            out.append((data[lane] >> c) if c <= 63 else 0)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 242, 221, 203, 69, 235]
class MaskedEvex512DestLowDataLowCountLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 221, 203, 69, 235],5,('x',3),75), ([98, 242, 221, 75, 69, 235],5,('x',3),67), ([98, 242, 253, 73, 69, 192],0,('x',0),1), ([98, 82, 133, 207, 69, 255],15,('x',15),255), ([98, 82, 189, 77, 69, 202],9,('x',10),133), ([98, 82, 165, 202, 69, 229],12,('x',13),186), ([98, 82, 253, 73, 69, 248],15,('x',8),1), ([98, 114, 133, 206, 69, 199],8,('x',7),254), ([98, 242, 237, 76, 69, 203],1,('x',3),36), ([98, 82, 149, 79, 69, 244],14,('x',12),215), ([98, 242, 205, 202, 69, 253],7,('x',5),106), ([98, 82, 181, 75, 69, 211],10,('x',11),147)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvq", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xF3),(1,0xF1),(1,0xF0),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xC3),(3,0xCB-0x08),(3,0xEB),(3,0xAB),(3,0x8B),(3,0xC8),(4,0x46),(4,0x44),(5,0x6B),(5,0xAB),(5,0x2B)]:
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
                        m.step(dec(mod, [98, 242, 221, 205, 69, 235] if z else [98, 242, 221, 77, 69, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[3], pack(COUNT))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 14: pack(DATA)})
                m.step(dec(mod, [98, 82, 141, 207, 69, 255]))
                self.assertEqual(m.zmm[15], model(0xF0, 1, count=OLD))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 1: pack(COUNT)})
                m.step(dec(mod, [98, 242, 253, 73, 69, 193]))
                self.assertEqual(m.zmm[0], model(0x55, 0, data=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 77, 69, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 205, 69, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 221, 205, 69, 235])); self.assertEqual(m.zmm[5], model(1 << 7, 1))
            m = machine(mod, k={5: 0xFF}, zmm={5: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 242, 213, 77, 69, 235])); self.assertEqual(m.zmm[5], model(0xFF, 0, old=DATA))
if __name__ == "__main__": unittest.main()
