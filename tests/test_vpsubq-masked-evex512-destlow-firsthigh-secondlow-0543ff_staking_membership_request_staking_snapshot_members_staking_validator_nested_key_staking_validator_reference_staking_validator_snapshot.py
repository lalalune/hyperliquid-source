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
DATA = [0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x123456789ABCDEF0, 0x876543210FEDCBA9, 0, 1, 0x5555555555555555]
COUNT = [0x8000000000000000, 1, 1, 0xEDCBA98765432110, 0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA]
OLD = [0xA500000000000000 + i * 7 for i in range(8)]
def model(mask, z, data=None, count=None, old=None):
    data = DATA if data is None else data; count = COUNT if count is None else count; old = OLD if old is None else old
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append((data[lane] - count[lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 241, 221, 195, 251, 235]
class MaskedEvex512DestLowFirstHighSecondLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 241, 221, 195, 251, 235],5,('x',3),331), ([98, 241, 221, 67, 251, 235],5,('x',3),323), ([98, 241, 253, 65, 251, 192],0,('x',0),257), ([98, 81, 133, 199, 251, 255],15,('x',15),511), ([98, 81, 189, 69, 251, 202],9,('x',10),389), ([98, 81, 149, 196, 251, 244],14,('x',12),476), ([98, 241, 245, 66, 251, 206],1,('x',6),274), ([98, 209, 205, 71, 251, 255],7,('x',15),359), ([98, 113, 165, 193, 251, 225],12,('x',1),441), ([98, 81, 229, 67, 251, 209],10,('x',9),307), ([98, 241, 141, 197, 251, 213],2,('x',5),493), ([98, 113, 133, 66, 251, 192],8,('x',0),498)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubq", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB1),(1,0xE1),(1,0xF2),(1,0xF0),(1,0xF3),(1,0xF9),(1,0xF5),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xD3),(3,0xCB),(3,0xE3),(3,0xA3),(3,0x83),(3,0xC0),(4,0xD4),(4,0xFA),(4,0xFD),(4,0xFE),(5,0x6B),(5,0xAB),(5,0x2B)]:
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
                        m.step(dec(mod, [98, 241, 221, 197, 251, 235] if z else [98, 241, 221, 69, 251, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(DATA)); self.assertEqual(m.zmm[3], pack(COUNT))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 30: pack(DATA)})
                m.step(dec(mod, [98, 81, 141, 199, 251, 255]))
                self.assertEqual(m.zmm[15], model(0xF0, 1, count=OLD))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(DATA)})
                m.step(dec(mod, [98, 241, 253, 65, 251, 192]))
                self.assertEqual(m.zmm[0], model(0x55, 0, count=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 241, 221, 69, 251, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 241, 221, 197, 251, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={5: pack(OLD), 20: pack(DATA), 3: pack(COUNT)})
            m.step(dec(mod, [98, 241, 221, 197, 251, 235])); self.assertEqual(m.zmm[5], model(1 << 7, 1))
            m = machine(mod, k={5: 0xFF}, zmm={5: pack(OLD), 20: pack(DATA)})
            m.step(dec(mod, [98, 241, 221, 69, 251, 237])); self.assertEqual(m.zmm[5], model(0xFF, 0, count=OLD))
if __name__ == "__main__": unittest.main()
