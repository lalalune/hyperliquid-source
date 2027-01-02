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
def pack8(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
A = [127, 128, 100, 156, 0, 255, 64, 192] + [(37 * i + 11) % 256 for i in range(8, 64)]
A2 = [5, 255, 2, 127, 1, 0, 17, 34] + [(53 * i + 7) % 256 for i in range(8, 64)]
B = [1, 255, 100, 156, 0, 1, 64, 192] + [(29 * i + 3) % 256 for i in range(8, 64)]
OLD = [(160 + 37 * i) % 256 for i in range(64)]
def model(a, b, old, mask, z):
    def sat(x, y):
        sx = x - 256 if x >= 128 else x
        sy = y - 256 if y >= 128 else y
        return max(-128, min(127, sx + sy)) & 0xFF
    return pack8([sat(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(64)])
ALL = (1 << 64) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,236,228],20,('x',4),339),([98,225,85,195,236,228],20,('x',4),347),([98,225,125,65,236,192],16,('x',0),257),([98,65,5,199,236,255],31,('x',15),511),([98,65,21,69,236,201],25,('x',9),469),([98,193,117,194,236,214],18,('x',14),282),([98,193,77,70,236,251],23,('x',11),358),([98,97,29,68,236,218],27,('x',2),452),([98,225,101,195,236,207],17,('x',7),315),([98,65,125,65,236,240],30,('x',8),257),([98,193,93,71,236,221],19,('x',13),327),([98,97,45,66,236,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpaddsb", ("x", a), b, 64, cc, 6))
                base = [98,225,85,67,236,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,235),(4,237),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF00, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,225,85,67,236,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,225,85,195,236,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack8(A2), 15: pack8(B)})
                m.step(dec(mod, [98,65,5,199,236,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={30: pack8(OLD), 16: pack8(A), 8: pack8(B)})
                m.step(dec(mod, [98,65,125,65,236,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={25: pack8(OLD), 29: pack8(A2), 9: pack8(B)})
                m.step(dec(mod, [98,65,21,69,236,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack8(OLD), 17: pack8(A), 14: pack8(B)})
                m.step(dec(mod, [98,193,117,194,236,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack8(OLD), 4: pack8(B)})
                m.step(dec(mod, [98,225,85,67,236,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,225,85,67,236,228]))
            lanes = [(m.zmm[20] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [(lambda x, y: max(-128, min(127, (x - 256 if x >= 128 else x) + (y - 256 if y >= 128 else y))) & 0xFF)(A[i], B[i]) for i in range(64)])
            self.assertEqual(lanes[0], 127)
            self.assertEqual(lanes[1], 128)
            self.assertEqual(lanes[2], 127)
            self.assertEqual(lanes[3], 128)
            m = machine(mod, k={3: 0}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,225,85,67,236,228])); self.assertEqual(m.zmm[20], pack8(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,225,85,195,236,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 63}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,225,85,67,236,228]))
            self.assertEqual((m.zmm[20] >> 504) & 0xFF, [(lambda x, y: max(-128, min(127, (x - 256 if x >= 128 else x) + (y - 256 if y >= 128 else y))) & 0xFF)(A[63], B[63])][0])
            self.assertEqual(m.zmm[20] & ((1 << 504) - 1), pack8(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
