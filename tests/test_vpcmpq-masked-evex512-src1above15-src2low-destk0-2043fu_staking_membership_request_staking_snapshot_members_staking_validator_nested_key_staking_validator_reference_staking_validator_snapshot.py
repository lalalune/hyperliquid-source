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
A = [0, 1, -1, 9223372036854775807, -9223372036854775808, 5, -5, 100]
B = [0, 2, 1, 9223372036854775807, -1, 5, 6, -100]
def model(a, b, mask, pred):
    out = 0
    for i in range(8):
        if mask >> i & 1:
            x, y = a[i], b[i]
            if (x == y, x < y, x <= y, False, x != y, x >= y, x > y, True)[pred]: out |= 1 << i
    return out
ALL = 0xFF
class MaskedReg512Src1Above15Src2LowDestK0(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, b, cc in [([98,243,213,67,31,196,0],('x',4),1347),([98,243,213,67,31,196,1],('x',4),1355),([98,243,253,65,31,192,2],('x',0),1041),([98,211,133,71,31,199,7],('x',15),2047),([98,211,149,69,31,193,3],('x',9),1885),([98,211,245,66,31,198,6],('x',14),1138),([98,211,157,70,31,192,5],('x',8),1838),([98,211,221,68,31,195,4],('x',11),1316),([98,211,141,65,31,192,0],('x',8),1921),([98,211,253,71,31,199,1],('x',15),1039)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpq", ("k", 0), b, 8, cc, 7))
                base = [98,243,213,67,31,196,0]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,242),(1,251),(2,85),(2,212),(2,215),(2,209),(3,195),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,30),(4,32),(4,63),(5,204),(5,252),(5,68),(5,4),(6,8),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0]:
                        m = machine(mod, k={0: (1 << 64) - 1, 3: mask}, zmm={21: pack64(A), 4: pack64(B)})
                        m.step(dec(mod, [98,243,213,67,31,196,pred]))
                        self.assertEqual(m.k[0], model(A, B, mask, pred), (pred, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(B), 15: pack64(A)})
                m.step(dec(mod, [98,211,133,71,31,199,7])); self.assertEqual(m.k[0], ALL)
                m = machine(mod, k={1: 0x55}, zmm={16: pack64(A), 0: pack64(B)})
                m.step(dec(mod, [98,243,253,65,31,192,2])); self.assertEqual(m.k[0], model(A, B, 0x55, 2))
                m = machine(mod, k={5: 0xAA}, zmm={29: pack64(B), 9: pack64(A)})
                m.step(dec(mod, [98,211,149,69,31,193,3])); self.assertEqual(m.k[0], 0)
                m = machine(mod, k={2: ALL}, zmm={17: pack64(A), 14: pack64(B)})
                m.step(dec(mod, [98,211,245,66,31,198,6])); self.assertEqual(m.k[0], model(A, B, ALL, 6))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,67,31,196,0])); self.assertEqual(m.k[0], 0x29)
            m = machine(mod, k={3: ALL}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,67,31,196,1])); self.assertEqual(m.k[0], 0x56)
            m = machine(mod, k={3: 0xAA}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,67,31,196,7])); self.assertEqual(m.k[0], 0xAA)
            m = machine(mod, k={0: ALL, 3: 0}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,67,31,196,7])); self.assertEqual(m.k[0], 0)
            m = machine(mod, k={3: ALL}, zmm={21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,243,213,67,31,196,3])); self.assertEqual(m.k[0], 0)
if __name__ == "__main__": unittest.main()
