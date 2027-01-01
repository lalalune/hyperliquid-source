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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
A = [81985529216486895, 163971058432973790, 245956587649460685, 327942116865947580, 409927646082434475, 491913175298921370, 573898704515408265, 655884233731895160]
B = [81985529216486895, 18282773015276577825, 18200787486060090930, 327942116865947580, 18036816427627117140, 17954830898410630245, 573898704515408265, 17790859839977656455]
def model(a, b, mask, old):
    out = old
    for i in range(8):
        if mask >> i & 1:
            if a[i] == b[i]: out |= 1 << i
            else: out &= ~(1 << i)
    return out & 0xFF
class MaskedReg512BothAbove15Kdest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,253,66,41,201],1,17,130),([98,146,221,71,41,255],7,31,167),([98,178,253,65,41,200],1,16,129),([98,146,189,67,41,209],2,25,195),([98,178,133,65,41,216],3,16,249),([98,146,245,69,41,224],4,24,141),([98,146,197,70,41,238],5,30,190),([98,178,157,66,41,243],6,19,226),([98,146,253,65,41,255],7,31,129),([98,146,133,71,41,207],1,31,255),([98,146,237,66,41,210],2,26,146),([98,178,173,68,41,218],3,18,212)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpeqq", ("k", a), ("x", b), 8, cc, 6))
                base = [98,178,253,66,41,201]
                bad = []
                for idx, val in [(1,50),(1,242),(1,162),(1,177),(1,176),(1,179),(2,125),(2,249),(2,252),(2,254),(2,255),(3,194),(3,34),(3,2),(3,98),(3,82),(3,74),(3,64),(4,40),(4,42),(5,137),(5,73),(5,9),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([98,242,253,66,41,207]); bad.append([98,178,253,74,41,201])
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,0xFF,0xAA,0x55,0x81,0x0F,0xF0,0x3C]:
                    for old in [0,0xFF,0xA5]:
                        m = machine(mod, k={2: mask, 1: old}, zmm={16: pack(A), 17: pack(B)})
                        m.step(dec(mod, [98,178,253,66,41,201]))
                        self.assertEqual(m.k[1], model(A, B, mask, old), (hex(mask),hex(old)))
                m = machine(mod, k={7: 0xFF}, zmm={20: pack(A), 31: pack(B)})
                m.step(dec(mod, [98,146,221,71,41,255])); self.assertEqual(m.k[7], model(A, B, 0xFF, 0xFF))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(A)})
                # src1==src2 register: all qwords equal where mask set
                m2 = machine(mod, k={1: 0x55}, zmm={16: pack(A)})
                m2.step(dec(mod, [98,178,253,65,41,200])); self.assertEqual(m2.k[1], 0x55)
                m = machine(mod, k={5: 0xAA, 4: 0x11}, zmm={17: pack(B), 24: pack(A)})
                m.step(dec(mod, [98,146,245,69,41,224])); self.assertEqual(m.k[4], model(B, A, 0xAA, 0x11))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF, 1: 0}, zmm={16: pack(A), 17: pack(A)})
            m.step(dec(mod, [98,178,253,66,41,201])); self.assertEqual(m.k[1], 0xFF)
            m = machine(mod, k={2: 0xFF, 1: 0xFF}, zmm={16: pack(A), 17: pack([x^((1<<64)-1) for x in A])})
            m.step(dec(mod, [98,178,253,66,41,201])); self.assertEqual(m.k[1], 0)
            m = machine(mod, k={2: 0, 1: 0xA5}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,253,66,41,201])); self.assertEqual(m.k[1], 0xA5)
            # dest equals writemask: mask read before write
            m = machine(mod, k={2: 0x81}, zmm={18: pack(A), 26: pack(B)})
            m.step(dec(mod, [98,146,237,66,41,210])); self.assertEqual(m.k[2], model(A, B, 0x81, 0x81))
            # only lane 6, equal there (6%3==0)
            m = machine(mod, k={2: 1<<6, 1: 0}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,253,66,41,201])); self.assertEqual(m.k[1], 1<<6)
            # lane1 not equal, mask only lane1, old set -> cleared
            m = machine(mod, k={2: 2, 1: 0xFF}, zmm={16: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,253,66,41,201])); self.assertEqual(m.k[1], 0xFF & ~2)
if __name__ == "__main__": unittest.main()
