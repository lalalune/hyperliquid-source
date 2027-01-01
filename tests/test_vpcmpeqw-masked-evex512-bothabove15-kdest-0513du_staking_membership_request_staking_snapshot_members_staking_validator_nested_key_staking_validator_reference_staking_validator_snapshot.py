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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [257, 548, 839, 1130, 1421, 1712, 2003, 2294, 2585, 2876, 3167, 3458, 3749, 4040, 4331, 4622, 4913, 5204, 5495, 5786, 6077, 6368, 6659, 6950, 7241, 7532, 7823, 8114, 8405, 8696, 8987, 9278]
B = [257, 64987, 64696, 1130, 64114, 63823, 2003, 63241, 62950, 2876, 62368, 62077, 3749, 61495, 61204, 4622, 60622, 60331, 5495, 59749, 59458, 6368, 58876, 58585, 7241, 58003, 57712, 8114, 57130, 56839, 8987, 56257]
def model(a, b, mask, old):
    out = old
    for i in range(32):
        if mask >> i & 1:
            if a[i] == b[i]: out |= 1 << i
            else: out &= ~(1 << i)
    return out & ((1 << 32) - 1)
class MaskedReg512BothAbove15Kdest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,125,66,117,201],1,17,130),([98,145,93,71,117,255],7,31,167),([98,177,125,65,117,200],1,16,129),([98,145,61,67,117,209],2,25,195),([98,177,5,65,117,216],3,16,249),([98,145,117,69,117,224],4,24,141),([98,145,69,70,117,238],5,30,190),([98,177,29,66,117,243],6,19,226),([98,145,125,65,117,255],7,31,129),([98,145,5,71,117,207],1,31,255),([98,145,109,66,117,210],2,26,146),([98,177,45,68,117,218],3,18,212)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpeqw", ("k", a), ("x", b), 32, cc, 6))
                base = [98,177,125,66,117,201]
                bad = []
                for idx, val in [(1,49),(1,241),(1,161),(1,178),(1,176),(1,185),(1,181),(2,253),(2,121),(2,124),(2,126),(3,194),(3,34),(3,2),(3,98),(3,82),(3,74),(3,64),(4,116),(4,118),(5,137),(5,73),(5,9),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([98,241,125,66,117,207]); bad.append([98,177,77,74,117,201])
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,(1<<32)-1,0xAAAAAAAA,0x55555555,0x80000001,0x0000FFFF,0xFFFF0000,0x3C3C3C3C]:
                    for old in [0,(1<<32)-1,0x89ABCDEF]:
                        m = machine(mod, k={2: mask, 1: old}, zmm={16: pack(A), 17: pack(B)})
                        m.step(dec(mod, [98,177,125,66,117,201]))
                        self.assertEqual(m.k[1], model(A, B, mask, old), (hex(mask),hex(old)))
                m = machine(mod, k={7: (1<<32)-1, 7: (1<<32)-1}, zmm={20: pack(A), 31: pack(B)})
                m.step(dec(mod, [98,145,93,71,117,255])); self.assertEqual(m.k[7], model(A, B, (1<<32)-1, (1<<32)-1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(A), 16: pack(B)})
                # src1==src2 register: all words equal where mask set
                m2 = machine(mod, k={1: 0x55555555}, zmm={16: pack(A)})
                m2.step(dec(mod, [98,177,125,65,117,200])); self.assertEqual(m2.k[1], 0x55555555)
                m = machine(mod, k={5: 0xAAAAAAAA, 4: 0x11111111}, zmm={17: pack(B), 24: pack(A)})
                m.step(dec(mod, [98,145,117,69,117,224])); self.assertEqual(m.k[4], model(B, A, 0xAAAAAAAA, 0x11111111))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1<<32)-1, 1: 0}, zmm={16: pack(A), 17: pack(A)})
            m.step(dec(mod, [98,177,125,66,117,201])); self.assertEqual(m.k[1], (1<<32)-1)
            m = machine(mod, k={2: (1<<32)-1, 1: (1<<32)-1}, zmm={16: pack(A), 17: pack([x^0xFFFF for x in A])})
            m.step(dec(mod, [98,177,125,66,117,201])); self.assertEqual(m.k[1], 0)
            m = machine(mod, k={2: 0, 1: 0xCAFEBABE}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,117,201])); self.assertEqual(m.k[1], 0xCAFEBABE)
            # dest equals writemask: mask read before write
            m = machine(mod, k={2: 0x80000001}, zmm={18: pack(A), 26: pack(B)})
            m.step(dec(mod, [98,145,109,66,117,210])); self.assertEqual(m.k[2], model(A, B, 0x80000001, 0x80000001))
            # only top lane, not equal there (31%3==1); lane30 equal (30%3==0)
            m = machine(mod, k={2: 1<<31, 1: 0}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,117,201])); self.assertEqual(m.k[1], 0)
            m = machine(mod, k={2: 1<<30, 1: 0}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,117,201])); self.assertEqual(m.k[1], 1<<30)
            # lane1 not equal, mask only lane1, old set -> cleared
            m = machine(mod, k={2: 2, 1: (1<<32)-1}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,117,201])); self.assertEqual(m.k[1], ((1<<32)-1) & ~2)
if __name__ == "__main__": unittest.main()
