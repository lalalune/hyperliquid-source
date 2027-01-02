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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
A = [128, 127, 255, 0, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 129]
A2 = [129, 1, 220, 183, 146, 109, 72, 35, 254, 217, 180, 143, 106, 69, 32, 251, 214, 177, 140, 103, 66, 29, 248, 211, 174, 137, 100, 63, 26, 245, 208, 171, 134, 97, 60, 23, 242, 205, 168, 131, 94, 57, 20, 239, 202, 165, 128, 91, 54, 17, 236, 199, 162, 125, 88, 51, 14, 233, 196, 159, 0, 255, 127, 128]
B = [127, 128, 0, 255, 156, 209, 6, 59, 112, 165, 218, 15, 68, 121, 174, 227, 24, 77, 130, 183, 236, 33, 86, 139, 192, 245, 42, 95, 148, 201, 254, 51, 104, 157, 210, 7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 127]
OLD = [165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228]
def s(x): return x - 256 if x >= 128 else x
def model(a, b, old, mask, z):
    return packb([(max(-128, min(127, s(a[i]) - s(b[i]))) & 0xFF) if mask >> i & 1 else (0 if z else old[i]) for i in range(64)])
ALL = (1 << 64) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,232,228],20,('x',4),339),([98,225,85,195,232,228],20,('x',4),347),([98,225,125,65,232,192],16,('x',0),257),([98,65,5,199,232,255],31,('x',15),511),([98,65,21,69,232,201],25,('x',9),469),([98,193,117,194,232,214],18,('x',14),282),([98,193,77,70,232,251],23,('x',11),358),([98,97,13,68,232,218],27,('x',2),484),([98,225,101,195,232,207],17,('x',7),315),([98,65,125,65,232,240],30,('x',8),257),([98,193,93,71,232,221],19,('x',13),327),([98,97,61,66,232,229],28,('x',5),386)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubsb", ("x", a), b, 64, cc, 6))
                base = [98,225,85,67,232,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,231),(4,233),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: packb(OLD), 21: packb(A), 4: packb(B)})
                    m.step(dec(mod, [98,225,85,67,232,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: packb(OLD), 21: packb(A), 4: packb(B)})
                    m.step(dec(mod, [98,225,85,195,232,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: packb(A2), 15: packb(B)})
                m.step(dec(mod, [98,65,5,199,232,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={30: packb(OLD), 16: packb(A), 8: packb(B)})
                m.step(dec(mod, [98,65,125,65,232,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={25: packb(OLD), 29: packb(A2), 9: packb(B)})
                m.step(dec(mod, [98,65,21,69,232,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: packb(OLD), 17: packb(A), 14: packb(B)})
                m.step(dec(mod, [98,193,117,194,232,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: packb(OLD), 4: packb(B)})
                m.step(dec(mod, [98,225,85,67,232,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: packb(OLD), 21: packb(A), 4: packb(B)})
            m.step(dec(mod, [98,225,85,67,232,228]))
            lanes = [(m.zmm[20] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [128, 127, 255, 1, 3, 243, 227, 211, 195, 127, 127, 147, 131, 128, 99, 83, 67, 128, 35, 19, 3, 243, 227, 127, 195, 179, 163, 147, 127, 115, 99, 128, 128, 51, 35, 19, 3, 243, 227, 211, 195, 179, 163, 127, 127, 128, 128, 83, 67, 51, 35, 19, 3, 243, 227, 211, 195, 127, 127, 147, 131, 128, 99, 128])
            self.assertEqual(lanes[0], 128)
            self.assertEqual(lanes[1], 127)
            self.assertEqual(lanes[2], 255)
            self.assertEqual(lanes[3], 1)
            m = machine(mod, k={3: 0}, zmm={20: packb(OLD), 21: packb(A), 4: packb(B)})
            m.step(dec(mod, [98,225,85,67,232,228])); self.assertEqual(m.zmm[20], packb(OLD))
            m = machine(mod, k={3: 0}, zmm={20: packb(OLD), 21: packb(A), 4: packb(B)})
            m.step(dec(mod, [98,225,85,195,232,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 63}, zmm={20: packb(OLD), 21: packb(A), 4: packb(B)})
            m.step(dec(mod, [98,225,85,67,232,228]))
            self.assertEqual((m.zmm[20] >> 504) & 0xFF, 128)
            self.assertEqual(m.zmm[20] & ((1 << 504) - 1), packb(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
