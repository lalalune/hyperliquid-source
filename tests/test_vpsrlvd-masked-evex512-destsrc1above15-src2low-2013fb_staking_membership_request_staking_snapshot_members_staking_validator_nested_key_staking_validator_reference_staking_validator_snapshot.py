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
A = [2147483648, 4294967295, 305419896, 1, 2147483649, 3735928559, 65536, 2147483647, 2863311530, 1431655765, 4278255360, 252645135, 1073741824, 3, 3221225472, 2]
A2 = [4294967295, 2147483648, 305419896, 65535, 4294901760, 1, 2, 2147483649, 3735928559, 2863311530, 1431655765, 2147483647, 1073741824, 3221225472, 65536, 4278255360]
B = [0, 1, 4, 31, 32, 33, 255, 8, 256, 257, 4294967264, 16, 2, 32, 7, 31]
OLD = [2768240640, 2785083649, 2801926658, 2818769667, 2835612676, 2852455685, 2869298694, 2886141703, 2902984712, 2919827721, 2936670730, 2953513739, 2970356748, 2987199757, 3004042766, 3020885775]
def model(a, b, old, mask, z):
    return pack32([(((a[i] >> (b[i] & 0xFF)) if (b[i] & 0xFF) < 32 else 0) if mask >> i & 1 else (0 if z else old[i])) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,69,228],20,('x',4),339),([98,226,85,195,69,228],20,('x',4),347),([98,226,125,65,69,192],16,('x',0),257),([98,66,5,199,69,255],31,('x',15),511),([98,66,21,69,69,201],25,('x',9),469),([98,194,117,194,69,214],18,('x',14),282),([98,194,77,70,69,251],23,('x',11),358),([98,98,29,68,69,218],27,('x',2),452),([98,226,101,195,69,207],17,('x',7),315),([98,66,125,65,69,240],30,('x',8),257),([98,194,93,71,69,221],19,('x',13),327),([98,98,45,66,69,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvd", ("x", a), b, 16, cc, 6))
                base = [98,226,85,67,69,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(1,230),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,68),(4,70),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0x00FF, 0xFF00, 0x0F0F, 0xF0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,226,85,67,69,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,226,85,195,69,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(A2), 15: pack32(B)})
                m.step(dec(mod, [98,66,5,199,69,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack32(A), 8: pack32(B)})
                m.step(dec(mod, [98,66,125,65,69,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack32(A2), 9: pack32(B)})
                m.step(dec(mod, [98,66,21,69,69,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack32(A), 14: pack32(B)})
                m.step(dec(mod, [98,194,117,194,69,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack32(OLD), 4: pack32(B)})
                m.step(dec(mod, [98,226,85,67,69,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,69,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0x80000000, 0x7FFFFFFF, 0x01234567, 0, 0, 0, 0, 0x007FFFFF, 0xAAAAAAAA, 0x2AAAAAAA, 0, 0x00000F0F, 0x10000000, 0, 0x01800000, 0])
            self.assertEqual(lanes[0], 0x80000000)
            self.assertEqual(lanes[1], 0x7FFFFFFF)
            self.assertEqual(lanes[4], 0)
            self.assertEqual(lanes[8], 0xAAAAAAAA)
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,69,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,195,69,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,69,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 0)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
