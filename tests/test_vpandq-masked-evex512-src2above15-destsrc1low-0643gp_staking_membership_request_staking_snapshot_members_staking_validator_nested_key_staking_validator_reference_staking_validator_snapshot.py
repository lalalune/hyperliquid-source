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
    for i, v in enumerate(vals): out |= v << (64 * i)
    return out
A = [81985529216486895, 18364758544493064720, 12297829382473034410, 6148914691236517205, 18374966859414961920, 1085102592571150095, 9223372036854775809, 18446744073709551615]
B = [18446744069414584320, 281470681808895, 14757395258967641292, 3689348814741910323, 17361641481138401520, 18374966859414961920, 18446744073709551615, 81985529216486895]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(a, b, old, mask, z):
    return pack([(a[i] & b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,229,74,219,209],2,("x",17),50),([98,177,229,202,219,209],2,("x",17),58),([98,17,253,207,219,255],15,("x",31),15),([98,177,133,73,219,192],0,("x",16),241),([98,49,213,75,219,204],9,("x",20),83),([98,17,141,205,219,197],8,("x",29),237),([98,177,245,78,219,251],7,("x",19),22),([98,177,173,76,219,221],3,("x",21),164),([98,49,205,74,219,230],12,("x",22),98),([98,177,237,73,219,201],1,("x",17),33),([98,145,189,73,219,232],5,("x",24),129),([98,49,197,79,219,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpandq", ("x", a), b, 64, cc, 6))
                base = [98,177,229,74,219,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,101),(2,225),(2,228),(2,230),(2,231),(3,42),(3,10),(3,106),(3,90),(3,66),(3,72),(4,0),(4,255),(4,0x54),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,74,219,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,202,219,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 0: pack(A), 31: pack(B)})
                m.step(dec(mod, [98,17,253,207,219,255])); self.assertEqual(m.zmm[15], model(A, B, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(B), 16: pack(A)})
                m.step(dec(mod, [98,177,133,73,219,192])); self.assertEqual(m.zmm[0], model(B, A, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(B), 20: pack(A)})
                m.step(dec(mod, [98,49,213,75,219,204])); self.assertEqual(m.zmm[9], model(B, A, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,141,205,219,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, 0xFF, 1))
                m = machine(mod, k={2: 0xFF}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,229,74,219,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,219,209])); self.assertEqual(m.zmm[2], 0x123456789abcdef80000000000000010f000f000f000f00f000f000f000f000111111111111111188888888888888880000ba98000032100123456700000000)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,219,209])); self.assertEqual(m.zmm[2], 0x123456789abcdef77777777777777770f000f000f000f005555555555555555111111111111111133333333333333330000ba98000032101111111111111111)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,219,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,202,219,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,219,209]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, A[7] & B[7])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
