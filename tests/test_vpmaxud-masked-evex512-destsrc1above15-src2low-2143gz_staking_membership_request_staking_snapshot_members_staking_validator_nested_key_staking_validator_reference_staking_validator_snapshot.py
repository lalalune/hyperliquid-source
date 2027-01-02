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
A = [0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, 0, 1, 0xFFFFFFFE, 0x12345678, 0xDEADBEEF, 5, 0x80000001, 0x40000000, 0xC0000000, 0x0000FFFF, 0xFFFF0000, 42, 0xAAAAAAAA]
A2 = [0x7FFFFFFF, 0x80000000, 1, 0xFFFFFFFF, 0, 2, 0x12345679, 0xDEADBEEE, 6, 0x7FFFFFFF, 0x40000001, 0xBFFFFFFF, 0x00010000, 0xFFFEFFFF, 41, 0x55555555]
B = [0x7FFFFFFF, 0x80000000, 1, 0xFFFFFFFF, 0, 2, 0x12345679, 0xDEADBEEE, 6, 0x7FFFFFFF, 0x40000001, 0xBFFFFFFF, 0x00010000, 0xFFFEFFFF, 41, 0x55555555]
OLD = [0xA0000000 + i for i in range(16)]
def model(a, b, mask, z, old=OLD):
    return pack32([max(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,63,228],20,('x',4),339),([98,226,85,195,63,228],20,('x',4),347),([98,226,125,65,63,192],16,('x',0),257),([98,66,5,199,63,255],31,('x',15),511),([98,66,21,69,63,201],25,('x',9),469),([98,194,117,194,63,214],18,('x',14),282),([98,194,29,70,63,251],23,('x',11),454),([98,98,13,68,63,218],27,('x',2),484),([98,226,61,67,63,207],17,('x',7),387),([98,66,125,65,63,240],30,('x',8),257),([98,194,45,71,63,221],19,('x',13),423),([98,98,109,66,63,229],28,('x',5),290)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxud", ("x", a), b, 16, cc, 6))
                base = [98,226,85,67,63,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(2,213),(2,84),(2,86),(2,87),(2,81),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,102),(4,62),(4,64),(4,253),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0xBEEF]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,226,85,67,63,228]))
                    self.assertEqual(m.zmm[20], model(A, B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                    m.step(dec(mod, [98,226,85,195,63,228]))
                    self.assertEqual(m.zmm[20], model(A, B, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(A2), 15: pack32(B)})
                m.step(dec(mod, [98,66,5,199,63,255])); self.assertEqual(m.zmm[31], model(A2, B, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack32(A), 8: pack32(B)})
                m.step(dec(mod, [98,66,125,65,63,240])); self.assertEqual(m.zmm[30], model(A, B, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack32(A2), 9: pack32(B)})
                m.step(dec(mod, [98,66,21,69,63,201])); self.assertEqual(m.zmm[25], model(A2, B, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack32(A), 14: pack32(B)})
                m.step(dec(mod, [98,194,117,194,63,214])); self.assertEqual(m.zmm[18], model(A, B, ALL, 1))
                m = machine(mod, k={3: 0xAAAA}, zmm={20: pack32(A), 4: pack32(B)})
                m.step(dec(mod, [98,226,93,67,63,228])); self.assertEqual(m.zmm[20], model(A, B, 0xAAAA, 0, old=A))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,63,228])); self.assertEqual(m.zmm[20], model(A, B, ALL, 0))
            self.assertEqual(m.zmm[20] & 0xFFFFFFFF, 0x80000000)
            self.assertEqual((m.zmm[20] >> 32) & 0xFFFFFFFF, 0x80000000)
            self.assertEqual((m.zmm[20] >> 64) & 0xFFFFFFFF, 0xFFFFFFFF)
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,63,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,195,63,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,67,63,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, max(A[15], B[15]))
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
            m = machine(mod, k={3: 1}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,226,85,195,63,228]))
            self.assertEqual(m.zmm[20] & 0xFFFFFFFF, 0x80000000); self.assertEqual(m.zmm[20] >> 32, 0)
if __name__ == "__main__": unittest.main()
