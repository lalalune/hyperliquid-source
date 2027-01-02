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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
A = [0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x0123456789ABCDEF, 0, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0xFF00FF00FF00FF00, 0x00000000FFFFFFFF]
A2 = [0x123456789ABCDEF0, 0x0F0F0F0F0F0F0F0F, 0xFFFFFFFFFFFFFFFF, 0x8000000000000001, 0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 0x00FF00FF00FF00FF, 0xFF00FF00FF00FF00]
B = [0x0F0F0F0F0F0F0F0F, 0xFFFFFFFFFFFFFFFF, 0xFEDCBA9876543210, 0xFFFFFFFFFFFFFFFF, 0xCCCCCCCCCCCCCCCC, 0x3333333333333333, 0x00FF00FF00FF00FF, 0xFFFFFFFF00000000]
OLD = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x1234567890ABCDEF]
def model(a, b, old, mask, z):
    return pack64([((~a[i] & 0xFFFFFFFFFFFFFFFF) & b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
ALL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,213,67,223,228],20,('x',4),339),([98,225,213,195,223,228],20,('x',4),347),([98,225,253,65,223,192],16,('x',0),257),([98,65,133,199,223,255],31,('x',15),511),([98,65,149,69,223,201],25,('x',9),469),([98,193,245,194,223,214],18,('x',14),282),([98,193,205,70,223,251],23,('x',11),358),([98,97,157,68,223,218],27,('x',2),452),([98,225,141,195,223,207],17,('x',7),491),([98,65,253,65,223,240],30,('x',8),257),([98,193,221,71,223,221],19,('x',13),327),([98,97,173,66,223,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpandnq", ("x", a), b, 8, cc, 6))
                base = [98,225,213,67,223,228]
                bad = []
                for idx, val in [(1,161),(1,241),(1,226),(1,224),(1,227),(2,85),(2,209),(2,212),(2,214),(2,215),(3,64),(3,83),(3,75),(3,35),(3,3),(3,99),(4,222),(4,224),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x18]:
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                    m.step(dec(mod, [98,225,213,67,223,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                    m.step(dec(mod, [98,225,213,195,223,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(A2), 15: pack64(B)})
                m.step(dec(mod, [98,65,133,199,223,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack64(OLD), 16: pack64(A), 8: pack64(B)})
                m.step(dec(mod, [98,65,253,65,223,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(OLD), 29: pack64(A2), 9: pack64(B)})
                m.step(dec(mod, [98,65,149,69,223,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack64(OLD), 17: pack64(A), 14: pack64(B)})
                m.step(dec(mod, [98,193,245,194,223,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: 0x3C}, zmm={21: pack64(A), 4: pack64(B)})
                m.step(dec(mod, [98,225,213,67,223,236])); self.assertEqual(m.zmm[21], model(A, B, A, 0x3C, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,223,228]))
            lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [0x0000000000000000, 0x7FFFFFFFFFFFFFFF, 0xFEDCBA9876543210, 0xFFFFFFFFFFFFFFFF, 0x4444444444444444, 0x2222222222222222, 0x00FF00FF00FF00FF, 0xFFFFFFFF00000000])
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 21: pack64(A2), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,223,228]))
            lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [0x0D0B09070503010F, 0xF0F0F0F0F0F0F0F0, 0x0000000000000000, 0x7FFFFFFFFFFFFFFE, 0x8888888888888888, 0x1111111111111111, 0x0000000000000000, 0x00FF00FF00000000])
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,223,228])); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,195,223,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,223,228]))
            self.assertEqual((m.zmm[20] >> 448) & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF00000000)
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64(OLD), 21: pack64(A2), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,223,228]))
            self.assertEqual((m.zmm[20] >> 448) & 0xFFFFFFFFFFFFFFFF, 0x00FF00FF00000000)
if __name__ == "__main__": unittest.main()
