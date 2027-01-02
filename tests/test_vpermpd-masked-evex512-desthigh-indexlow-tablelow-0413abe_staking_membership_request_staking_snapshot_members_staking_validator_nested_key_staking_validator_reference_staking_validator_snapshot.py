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
IDX = [0, 7, 8, 15, 0xFFFFFFFFFFFFFFF8, 0xFFFFFFFFFFFFFFFF, 3, 0x123456789ABCDEF5]
TAB = [(0x1000000000000000 + i * 0x111111111111111 + 7) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
OLD = [(0xA500000000000000 + i * 0x0101010101010101 + 3) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
def model(mask, z, idx=None, tab=None, old=None):
    idx = IDX if idx is None else idx; tab = TAB if tab is None else tab; old = OLD if old is None else old
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(tab[idx[lane] & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 226, 237, 74, 22, 203]
class MaskedEvex512DestHighIndexLowTableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 237, 74, 22, 203],17,('x',3),34), ([98, 226, 237, 202, 22, 203],17,('x',3),42), ([98, 226, 253, 201, 22, 192],16,('x',0),9), ([98, 66, 133, 207, 22, 255],31,('x',15),255), ([98, 194, 221, 75, 22, 236],21,('x',12),67), ([98, 66, 189, 205, 22, 192],24,('x',8),141), ([98, 194, 141, 78, 22, 225],20,('x',9),230), ([98, 66, 149, 203, 22, 238],29,('x',14),219), ([98, 98, 237, 76, 22, 242],30,('x',2),36), ([98, 194, 165, 79, 22, 243],22,('x',11),183), ([98, 98, 213, 201, 22, 213],26,('x',5),89), ([98, 194, 149, 78, 22, 213],18,('x',13),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermpd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE1),(1,0xE3),(1,0xE0),(1,0xE6),(1,0xEA),(2,0x6D),(2,0xE9),(2,0xEC),(2,0xEE),(2,0xEF),(3,0x2A),(3,0x0A),(3,0x6A),(3,0x5A),(3,0x42),(3,0x48),(4,0x17),(4,0x15),(4,0x36),(4,0x77),(5,0x8B),(5,0x4B),(5,0x0B)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0xF0, 0x0F, 0xCC]:
                        m = machine(mod, k={5: mask}, zmm={17: pack(OLD) | (0xFF << 512), 2: pack(IDX), 3: pack(TAB)})
                        m.step(dec(mod, [98, 226, 237, 205, 22, 203] if z else [98, 226, 237, 77, 22, 203]))
                        self.assertEqual(m.zmm[17], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[17], m.zmm[17] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[2], pack(IDX)); self.assertEqual(m.zmm[3], pack(TAB))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 15: pack(TAB)})
                m.step(dec(mod, [98, 66, 133, 207, 22, 255]))
                self.assertEqual(m.zmm[31], model(0xF0, 1, idx=TAB, tab=TAB))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(IDX)})
                m.step(dec(mod, [98, 226, 253, 73, 22, 192]))
                self.assertEqual(m.zmm[16], model(0x55, 0, idx=IDX, tab=IDX))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={17: pack(OLD), 2: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 237, 77, 22, 203])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={17: pack(OLD), 2: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 237, 205, 22, 203])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={5: 1 << 7}, zmm={17: pack(OLD), 2: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 237, 205, 22, 203])); self.assertEqual(m.zmm[17], model(1 << 7, 1))
            m = machine(mod, k={5: 0xFF}, zmm={17: pack(OLD), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 229, 77, 22, 203])); self.assertEqual(m.zmm[17], model(0xFF, 0, idx=TAB, tab=TAB))
if __name__ == "__main__": unittest.main()
