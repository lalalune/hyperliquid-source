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
A = [0, 1, 18446744073709551615, 9223372036854775808, 5, 10, 7, 123]
A2 = [9, 0, 9223372036854775807, 9223372036854775808, 18446744073709551615, 3, 3, 4]
B = [0, 2, 18446744073709551615, 9223372036854775807, 5, 9, 8, 123]
def model(a, b, mask, pred):
    out = 0
    for i in range(8):
        x, y = a[i], b[i]
        bit = [x == y, x < y, x <= y, False, x != y, x >= y, x > y, True][pred & 7]
        if bit and mask >> i & 1: out |= 1 << i
    return out
ALL = 0xFF
class MaskedReg512Src1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,243,213,66,30,220,1],3,('x',4),426),([98,243,213,66,30,220,0],3,('x',4),170),([98,243,253,65,30,200,7],1,('x',0),1921),([98,211,133,65,30,255,5],7,('x',15),1529),([98,211,245,71,30,214,6],2,('x',14),1679),([98,211,221,67,30,225,3],4,('x',9),931),([98,243,237,70,30,234,4],5,('x',2),1174),([98,243,213,66,30,196,2],0,('x',4),682),([98,211,181,69,30,240,0],6,('x',8),205),([98,243,213,66,30,220,249],3,('x',4),63914)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpuq", ("k", a), b, 8, cc, 7))
                base = [98,243,213,66,30,220,1]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,247),(1,242),(1,240),(2,85),(2,209),(2,212),(2,214),(2,215),(3,194),(3,34),(3,2),(3,98),(3,82),(3,74),(3,64),(4,31),(4,63),(5,156),(5,92),(5,28)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    for mask in [0, ALL, 0xAA, 0x55, (1 << 7) | 1, 0x0F, 0xF0, 0x3C]:
                        raw = [98,243,213,66,30,220,pred]
                        m = machine(mod, k={2: mask, 3: 0xFFFF}, zmm={21: pack64(A), 4: pack64(B)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.k[3], model(A, B, mask, pred), (pred, hex(mask)))
                m = machine(mod, k={1: ALL}, zmm={31: pack64(A2), 15: pack64(B)})
                m.step(dec(mod, [98,211,133,65,30,255,5])); self.assertEqual(m.k[7], model(A2, B, ALL, 5))
                m = machine(mod, k={7: 0x55}, zmm={17: pack64(A), 14: pack64(B)})
                m.step(dec(mod, [98,211,245,71,30,214,6])); self.assertEqual(m.k[2], model(A, B, 0x55, 6))
                m = machine(mod, k={6: 0xAA}, zmm={18: pack64(A2), 2: pack64(B)})
                m.step(dec(mod, [98,243,237,70,30,234,4])); self.assertEqual(m.k[5], model(A2, B, 0xAA, 4))
                m = machine(mod, k={1: ALL}, zmm={16: pack64(A), 0: pack64(B)})
                m.step(dec(mod, [98,243,253,65,30,200,7])); self.assertEqual(m.k[1], ALL)
                m = machine(mod, k={2: 0x0F}, zmm={21: pack64(A), 4: pack64(B)})
                m.step(dec(mod, [98,243,213,66,30,220,249])); self.assertEqual(m.k[3], model(A, B, 0x0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            want = [0x95, 0x42, 0xD7, 0x00, 0x6A, 0xBD, 0x28, 0xFF]
            for pred in range(8):
                m = machine(mod, k={2: ALL}, zmm={21: pack64(A), 4: pack64(B)})
                m.step(dec(mod, [98,243,213,66,30,220,pred]))
                self.assertEqual(m.k[3], want[pred], pred)
            m = machine(mod, k={2: 0}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,66,30,220,7])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,66,30,220,0])); self.assertEqual(m.k[3], 1 << 7)
            m = machine(mod, k={2: 1}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,66,30,220,1])); self.assertEqual(m.k[3], 0)
if __name__ == "__main__": unittest.main()
