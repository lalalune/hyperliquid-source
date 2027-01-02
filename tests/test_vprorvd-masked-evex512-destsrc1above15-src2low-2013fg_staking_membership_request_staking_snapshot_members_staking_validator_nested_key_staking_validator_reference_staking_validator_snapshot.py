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
def ror32(v, c):
    c &= 31
    return (((v & 0xFFFFFFFF) >> c) | (((v & 0xFFFFFFFF) << ((32 - c) & 31)) & 0xFFFFFFFF)) & 0xFFFFFFFF if c else v & 0xFFFFFFFF
A = [0, 1, 2147483648, 4294967295, 305419896, 2147483649, 2863311530, 1431655765, 255, 4278190080, 3735928559, 16909060, 2147483647, 324508639, 4042322160, 65536]
A2 = [5, 4294967295, 2, 2147483647, 1, 0, 11184810, 1431655766, 858993459, 2863311530, 123456789, 987654321, 2147483648, 42, 4278255360, 305419896]
B = [0, 1, 1, 31, 8, 32, 33, 63, 64, 255, 4, 16, 4294967295, 7, 12, 15]
OLD = [40960, 40997, 41034, 41071, 41108, 41145, 41182, 41219, 41256, 41293, 41330, 41367, 41404, 41441, 41478, 41515]
def model(a, b, old, mask, z):
    return pack32([ror32(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,20,228],20,('x',4),339),([98,226,85,195,20,228],20,('x',4),347),([98,226,125,65,20,192],16,('x',0),257),([98,66,5,199,20,255],31,('x',15),511),([98,66,21,69,20,201],25,('x',9),469),([98,194,117,194,20,214],18,('x',14),282),([98,194,77,70,20,251],23,('x',11),358),([98,98,29,68,20,218],27,('x',2),452),([98,226,101,195,20,207],17,('x',7),315),([98,66,125,65,20,240],30,('x',8),257),([98,194,93,71,20,221],19,('x',13),327),([98,98,45,66,20,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprorvd", ("x", a), b, 16, cc, 6))
                base = [98,226,85,67,20,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,21),(4,255),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F, 0xF0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,226,85,67,20,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,226,85,195,20,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(A2), 15: pack32(B)})
                m.step(dec(mod, [98,66,5,199,20,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack32(A), 8: pack32(B)})
                m.step(dec(mod, [98,66,125,65,20,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack32(A2), 9: pack32(B)})
                m.step(dec(mod, [98,66,21,69,20,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack32(A), 14: pack32(B)})
                m.step(dec(mod, [98,194,117,194,20,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack32(OLD), 4: pack32(B)})
                m.step(dec(mod, [98,226,85,67,20,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,20,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0, 2147483648, 1073741824, 4294967295, 2014458966, 2147483649, 1431655765, 2863311530, 255, 4261412865, 4260027374, 50594050, 4294967294, 3190206263, 252645135, 2])
            self.assertEqual(lanes[1], 0x80000000)
            self.assertEqual(lanes[5], 0x80000001)
            self.assertEqual(lanes[8], 0xFF)
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,20,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,195,20,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,20,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 2)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
