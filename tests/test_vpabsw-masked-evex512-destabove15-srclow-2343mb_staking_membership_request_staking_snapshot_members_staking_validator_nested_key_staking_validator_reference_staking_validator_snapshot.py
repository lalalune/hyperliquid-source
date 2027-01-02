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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC = [0, 1, 0xFFFF, 0x8000, 0x7FFF, 0x8001, 0xFFFE, 2, 0xC000, 0x4000, 0x9ABC, 0x1234, 0x8000, 0xFFFF, 0x0100, 0xFF00, 0x7F00, 0x8100, 0x000F, 0xFFF1, 0x5555, 0xAAAA, 0xD555, 0x2AAA, 0x8002, 0x7FFE, 3, 0xFFFD, 0x6000, 0xA000, 0x00FF, 0xFF01]
OLD = [0x2000 + i for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            v = SRC[lane]
            out.append((-v) & 0xFFFF if v & 0x8000 else v)
        else:
            out.append(0 if z else OLD[lane])
    return pack(out)
BASE = [98, 226, 125, 203, 29, 228]
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 125, 75, 29, 228],20,('x',4),3), ([98, 226, 125, 203, 29, 228],20,('x',4),11), ([98, 226, 125, 201, 29, 192],16,('x',0),9), ([98, 66, 125, 207, 29, 255],31,('x',15),15), ([98, 66, 125, 77, 29, 201],25,('x',9),5), ([98, 66, 125, 202, 29, 192],24,('x',8),10), ([98, 226, 125, 78, 29, 201],17,('x',1),6), ([98, 66, 125, 204, 29, 246],30,('x',14),12), ([98, 226, 125, 79, 29, 255],23,('x',7),7), ([98, 66, 125, 201, 29, 228],28,('x',12),9), ([98, 194, 125, 75, 29, 210],18,('x',10),3), ([98, 98, 125, 205, 29, 218],27,('x',2),13)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpabsw", ("x", a), b, 32, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE1),(1,0xE0),(1,0xE6),(1,0xEA),(2,0x7C),(2,0xFD),(2,0x7E),(2,0x6D),(2,0x79),(3,0x8B),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x1C),(4,0x1E),(4,0xDC),(5,0x64),(5,0xA4),(5,0x04)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 4: pack(SRC)})
                        m.step(dec(mod, [98, 226, 125, 203 if z else 75, 29, 228]))
                        self.assertEqual(m.zmm[20], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[20], m.zmm[20] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(SRC))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: pack(OLD), 15: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 207, 29, 255])); self.assertEqual(m.zmm[31], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(OLD), 0: pack(SRC)})
                m.step(dec(mod, [98, 226, 125, 73, 29, 192])); self.assertEqual(m.zmm[16], model(0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 205, 29, 201])); self.assertEqual(m.zmm[25], model(0xAAAAAAAA, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 203, 29, 228]))
            self.assertEqual([(m.zmm[20] >> (16*i)) & 0xFFFF for i in range(8)], [0, 1, 1, 0x8000, 0x7FFF, 0x7FFF, 2, 2])
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 75, 29, 228])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 203, 29, 228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 0x80000000}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 203, 29, 228]))
            self.assertEqual(m.zmm[20], 0x00FF << 496)
if __name__ == "__main__": unittest.main()
