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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [0, 1, 31, 32, 63, 64, 65535, 33, 2, 30, 95, 128, 17, 48, 80, 15, 16, 47, 79, 111, 255, 256, 7, 24, 8, 40, 72, 104, 31, 0, 62, 94]
A2 = [31, 30, 0, 1, 62, 61, 32, 33, 15, 16, 47, 48, 95, 96, 127, 128, 255, 224, 3, 34, 65, 96, 12, 44, 20, 52, 84, 116, 31, 31, 0, 0]
B = [5000 + 13 * i for i in range(32)]
OLD = [1000, 1037, 1074, 1111, 1148, 1185, 1222, 1259, 1296, 1333, 1370, 1407, 1444, 1481, 1518, 1555, 1592, 1629, 1666, 1703, 1740, 1777, 1814, 1851, 1888, 1925, 1962, 1999, 2036, 2073, 2110, 2147]
def model(a, b, old, mask, z):
    return pack16([b[a[i] & 31] if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,213,67,141,228],20,('x',4),339),([98,226,213,195,141,228],20,('x',4),347),([98,226,253,65,141,192],16,('x',0),257),([98,66,133,199,141,255],31,('x',15),511),([98,66,149,69,141,201],25,('x',9),469),([98,194,245,194,141,214],18,('x',14),282),([98,194,229,70,141,251],23,('x',11),310),([98,98,141,68,141,218],27,('x',2),484),([98,226,189,195,141,207],17,('x',7),395),([98,66,253,65,141,240],30,('x',8),257),([98,194,157,199,141,221],19,('x',13),463),([98,98,205,66,141,229],28,('x',5),354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 32, cc, 6))
                base = [98,226,213,67,141,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,225),(1,224),(1,227),(2,85),(2,209),(2,212),(2,214),(2,215),(3,64),(3,83),(3,75),(3,35),(3,3),(3,99),(4,140),(4,142),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00, 0x0F0F0F0F]:
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,226,213,67,141,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,226,213,195,141,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack16(OLD), 31: pack16(A2), 15: pack16(B)})
                m.step(dec(mod, [98,66,133,199,141,255])); self.assertEqual(m.zmm[31], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={30: pack16(OLD), 16: pack16(A), 8: pack16(B)})
                m.step(dec(mod, [98,66,253,65,141,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack16(OLD), 29: pack16(A2), 9: pack16(B)})
                m.step(dec(mod, [98,66,149,69,141,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack16(OLD), 17: pack16(A), 14: pack16(B)})
                m.step(dec(mod, [98,194,245,194,141,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                alias_a = list(OLD)
                m = machine(mod, k={3: ALL}, zmm={21: pack16(OLD), 4: pack16(B)})
                m.step(dec(mod, [98,226,213,67,141,236])); self.assertEqual(m.zmm[21], model(alias_a, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,213,67,141,228]))
            lanes = [(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [5000, 5013, 5403, 5000, 5403, 5000, 5403, 5013, 5026, 5390, 5403, 5000, 5221, 5208, 5208, 5195, 5208, 5195, 5195, 5195, 5403, 5000, 5091, 5312, 5104, 5104, 5104, 5104, 5403, 5000, 5390, 5390])
            self.assertEqual(lanes[:8], [5000, 5013, 5403, 5000, 5403, 5000, 5403, 5013])
            self.assertEqual(lanes[8], 5026)
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack16(A2), 4: pack16(B)})
            m.step(dec(mod, [98,226,213,67,141,228]))
            lanes = [(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [5403, 5390, 5000, 5013, 5390, 5377, 5000, 5013, 5195, 5208, 5195, 5208, 5403, 5000, 5403, 5000, 5403, 5000, 5039, 5026, 5013, 5000, 5156, 5156, 5260, 5260, 5260, 5260, 5403, 5403, 5000, 5000])
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,213,67,141,228])); self.assertEqual(m.zmm[20], pack16(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,213,195,141,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,213,67,141,228]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, 5390)
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
