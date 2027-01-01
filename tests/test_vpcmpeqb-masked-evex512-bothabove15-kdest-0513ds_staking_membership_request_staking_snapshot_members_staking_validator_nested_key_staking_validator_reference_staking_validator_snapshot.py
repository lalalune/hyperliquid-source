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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
A = [1, 4, 7, 10, 13, 16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61, 64, 67, 70, 73, 76, 79, 82, 85, 88, 91, 94, 97, 100, 103, 106, 109, 112, 115, 118, 121, 124, 127, 130, 133, 136, 139, 142, 145, 148, 151, 154, 157, 160, 163, 166, 169, 172, 175, 178, 181, 184, 187, 190]
B = [1, 251, 248, 10, 242, 239, 19, 233, 230, 28, 224, 221, 37, 215, 212, 46, 206, 203, 55, 197, 194, 64, 188, 185, 73, 179, 176, 82, 170, 167, 91, 161, 158, 100, 152, 149, 109, 143, 140, 118, 134, 131, 127, 125, 122, 136, 116, 113, 145, 107, 104, 154, 98, 95, 163, 89, 86, 172, 80, 77, 181, 71, 68, 190]
def model(a, b, mask, old):
    out = old
    for i in range(64):
        if mask >> i & 1:
            if a[i] == b[i]: out |= 1 << i
            else: out &= ~(1 << i)
    return out & ((1 << 64) - 1)
class MaskedReg512BothAbove15Kdest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,125,66,116,201],1,17,130),([98,145,93,71,116,255],7,31,167),([98,177,125,65,116,200],1,16,129),([98,145,61,67,116,209],2,25,195),([98,177,5,65,116,216],3,16,249),([98,145,117,69,116,224],4,24,141),([98,145,69,70,116,238],5,30,190),([98,177,29,66,116,243],6,19,226),([98,145,125,65,116,255],7,31,129),([98,145,5,71,116,207],1,31,255),([98,145,109,66,116,210],2,26,146),([98,177,45,68,116,218],3,18,212)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpeqb", ("k", a), ("x", b), 64, cc, 6))
                base = [98,177,125,66,116,201]
                bad = []
                for idx, val in [(1,49),(1,241),(1,161),(1,178),(1,176),(1,185),(1,181),(2,253),(2,121),(2,124),(2,126),(3,194),(3,34),(3,2),(3,98),(3,82),(3,74),(3,64),(4,115),(4,117),(5,137),(5,73),(5,9),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([98,241,125,66,116,207]); bad.append([98,177,77,74,116,201])
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,(1<<64)-1,0xAAAAAAAAAAAAAAAA,0x5555555555555555,0x8000000000000001,0x00000000FFFFFFFF,0xFFFFFFFF00000000,0x3C3C3C3C3C3C3C3C]:
                    for old in [0,(1<<64)-1,0x0123456789ABCDEF]:
                        m = machine(mod, k={2: mask, 1: old}, zmm={16: pack(A), 17: pack(B)})
                        m.step(dec(mod, [98,177,125,66,116,201]))
                        self.assertEqual(m.k[1], model(A, B, mask, old), (hex(mask),hex(old)))
                m = machine(mod, k={7: (1<<64)-1, 7: (1<<64)-1}, zmm={20: pack(A), 31: pack(B)})
                m.step(dec(mod, [98,145,93,71,116,255])); self.assertEqual(m.k[7], model(A, B, (1<<64)-1, (1<<64)-1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(A), 16: pack(B)})
                # src1==src2 register: all bytes equal where mask set
                m2 = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(A)})
                m2.step(dec(mod, [98,177,125,65,116,200])); self.assertEqual(m2.k[1], 0x5555555555555555)
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA, 4: 0x1111111111111111}, zmm={17: pack(B), 24: pack(A)})
                m.step(dec(mod, [98,145,117,69,116,224])); self.assertEqual(m.k[4], model(B, A, 0xAAAAAAAAAAAAAAAA, 0x1111111111111111))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1<<64)-1, 1: 0}, zmm={16: pack(A), 17: pack(A)})
            m.step(dec(mod, [98,177,125,66,116,201])); self.assertEqual(m.k[1], (1<<64)-1)
            m = machine(mod, k={2: (1<<64)-1, 1: (1<<64)-1}, zmm={16: pack(A), 17: pack([x^0xFF for x in A])})
            m.step(dec(mod, [98,177,125,66,116,201])); self.assertEqual(m.k[1], 0)
            m = machine(mod, k={2: 0, 1: 0xDEADBEEFCAFEBABE}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,116,201])); self.assertEqual(m.k[1], 0xDEADBEEFCAFEBABE)
            # dest equals writemask: mask read before write
            m = machine(mod, k={2: 0x8000000000000001}, zmm={18: pack(A), 26: pack(B)})
            m.step(dec(mod, [98,145,109,66,116,210])); self.assertEqual(m.k[2], model(A, B, 0x8000000000000001, 0x8000000000000001))
            # only top lane, equal there (63%3==0)
            m = machine(mod, k={2: 1<<63, 1: 0}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,116,201])); self.assertEqual(m.k[1], 1<<63)
            # lane1 not equal, mask only lane1, old set -> cleared
            m = machine(mod, k={2: 2, 1: (1<<64)-1}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,125,66,116,201])); self.assertEqual(m.k[1], ((1<<64)-1) & ~2)
if __name__ == "__main__": unittest.main()
