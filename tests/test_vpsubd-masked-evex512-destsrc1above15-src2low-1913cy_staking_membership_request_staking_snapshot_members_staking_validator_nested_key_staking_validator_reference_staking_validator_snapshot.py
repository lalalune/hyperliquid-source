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
A = [0, 1, 0xFFFFFFFF, 0x80000000, 12345, 0x7FFFFFFF, 10, 0, 0xDEADBEEF, 5, 1000000, 0xFFFFFFFE, 42, 0x12345678, 7, 0x80000001]
A2 = [0x80000001, 7, 0x12345678, 42, 0xFFFFFFFE, 1000000, 5, 0xDEADBEEF, 0, 10, 0x7FFFFFFF, 12345, 0x80000000, 0xFFFFFFFF, 1, 0]
B = [1, 1, 1, 1, 12345, 0xFFFFFFFF, 20, 0, 0x11111111, 10, 999999, 2, 42, 0x12345679, 7, 1]
OLD = [1000 + 37 * i for i in range(16)]
def model(a, b, old, mask, z):
    return pack32([((a[i] - b[i]) & 0xFFFFFFFF) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,250,228],20,('x',4),339),([98,225,85,195,250,228],20,('x',4),347),([98,225,125,65,250,192],16,('x',0),257),([98,65,5,199,250,255],31,('x',15),511),([98,65,21,69,250,201],25,('x',9),469),([98,193,117,194,250,214],18,('x',14),282),([98,193,77,70,250,251],23,('x',11),358),([98,97,29,68,250,218],27,('x',2),452),([98,225,61,195,250,207],17,('x',7),395),([98,65,125,65,250,240],30,('x',8),257),([98,193,45,71,250,221],19,('x',13),423),([98,97,93,66,250,229],28,('x',5),322)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubd", ("x", a), b, 16, cc, 6))
                base = [98,225,85,67,250,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,227),(2,213),(2,81),(2,84),(2,86),(3,64),(3,83),(3,75),(3,3),(3,35),(3,99),(4,249),(4,251),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F, 0xF0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,225,85,67,250,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,225,85,195,250,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(A2), 15: pack32(B)})
                m.step(dec(mod, [98,65,5,199,250,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack32(A), 8: pack32(B)})
                m.step(dec(mod, [98,65,125,65,250,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack32(A2), 9: pack32(B)})
                m.step(dec(mod, [98,65,21,69,250,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack32(A), 14: pack32(B)})
                m.step(dec(mod, [98,193,117,194,250,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: 0xAAAA}, zmm={21: pack32(A), 4: pack32(B)})
                m.step(dec(mod, [98,225,85,67,250,236])); self.assertEqual(m.zmm[21], model(A, B, A, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,67,250,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0xFFFFFFFF, 0, 0xFFFFFFFE, 0x7FFFFFFF, 0, 0x80000000, 0xFFFFFFF6, 0, 0xCD9CADDE, 0xFFFFFFFB, 1, 0xFFFFFFFC, 0, 0xFFFFFFFF, 0, 0x80000000])
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,67,250,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,195,250,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,67,250,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 0x80000000)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
