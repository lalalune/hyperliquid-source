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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [0xA0000000 + i for i in range(16)]
B = [0xB0000000 + i for i in range(16)]
OLD = [0xC0000000 + i for i in range(16)]
def model(a, b, old, mask, z):
    lanes = []
    for chunk in range(4):
        for j in range(2):
            lanes.append(a[4 * chunk + j]); lanes.append(b[4 * chunk + j])
    return pack([lanes[i] if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,84,67,20,228],20,('x',4),339),([98,225,84,195,20,228],20,('x',4),347),([98,225,124,65,20,192],16,('x',0),257),([98,65,4,199,20,255],31,('x',15),511),([98,65,20,69,20,201],25,('x',9),469),([98,193,116,194,20,214],18,('x',14),282),([98,193,28,70,20,251],23,('x',11),454),([98,97,12,68,20,218],27,('x',2),484),([98,225,60,67,20,207],17,('x',7),387),([98,65,124,65,20,240],30,('x',8),257),([98,193,44,71,20,221],19,('x',13),423),([98,97,108,66,20,229],28,('x',5),290)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpcklps", ("x", a), b, 16, cc, 6))
                base = [98,225,84,67,20,228]
                bad = []
                for idx, val in [(1,161),(1,241),(1,226),(1,224),(1,227),(1,233),(2,212),(2,80),(2,85),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,21),(4,19),(4,197),(5,164),(5,100),(5,36)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                    m.step(dec(mod, [98,225,84,67,20,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                    m.step(dec(mod, [98,225,84,195,20,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,65,4,199,20,255])); self.assertEqual(m.zmm[31], model(A, B, A, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack(OLD), 16: pack(A), 8: pack(B)})
                m.step(dec(mod, [98,65,124,65,20,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack(OLD), 29: pack(A), 9: pack(B)})
                m.step(dec(mod, [98,65,20,69,20,201])); self.assertEqual(m.zmm[25], model(A, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={20: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,225,92,67,20,228])); self.assertEqual(m.zmm[20], model(A, B, A, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,84,67,20,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[:4], [A[0], B[0], A[1], B[1]])
            self.assertEqual(lanes[4:8], [A[4], B[4], A[5], B[5]])
            self.assertEqual(lanes[12:], [A[12], B[12], A[13], B[13]])
            self.assertEqual(m.zmm[20], model(A, B, OLD, ALL, 0))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,84,67,20,228])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,84,195,20,228])); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
