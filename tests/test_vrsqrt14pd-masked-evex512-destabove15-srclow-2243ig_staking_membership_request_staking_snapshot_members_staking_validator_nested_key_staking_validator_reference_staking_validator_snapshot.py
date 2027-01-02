import struct, sys, unittest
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
S1 = [4598175219545276416, 4611686018427387904, 4625196817309499392, 4636737291354636288, 4602678819172646912, 4613937818241073152, 1, 9218868437227405313]
S2 = [0, 9223372036854775808, 9218868437227405312, 18442240474082181120, 9221120237041090560, 4607182418800017408, 4616189618054758400, 13830554455654793216]
OLD = [4607182418800017408, 4607464997600166145, 4607747576400314882, 4608030155200463619, 4608312734000612356, 4608595312800761093, 4608877891600909830, 4609160470401058567]
def _rsqrt64(bits64):
    sign, exp, frac = bits64 >> 63, (bits64 >> 52) & 0x7FF, bits64 & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return bits64 | 0x0008000000000000
    if sign and (exp or frac): return 0xFFF8000000000000
    if exp == 0x7FF: return 0
    if exp == 0 and frac == 0: return (sign << 63) | 0x7FF0000000000000
    val = struct.unpack('<d', struct.pack('<Q', bits64))[0]
    return struct.unpack('<Q', struct.pack('<d', val ** -0.5))[0]
def model(src, old, mask, z):
    return pack([_rsqrt64(src[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,253,75,78,228],20,('x',4),3),([98,226,253,203,78,228],20,('x',4),11),([98,226,253,73,78,192],16,('x',0),1),([98,66,253,207,78,255],31,('x',15),15),([98,66,253,77,78,201],25,('x',9),5),([98,194,253,74,78,214],18,('x',14),2),([98,194,253,78,78,251],23,('x',11),6),([98,98,253,76,78,218],27,('x',2),4),([98,226,253,75,78,207],17,('x',7),3),([98,66,253,73,78,240],30,('x',8),1),([98,194,253,79,78,221],19,('x',13),7),([98,98,253,202,78,229],28,('x',5),10)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrsqrt14pd", ("x", a), b, 64, cc, 6))
                base = [98,226,253,75,78,228]
                bad = []
                for idx, val in [(1,162),(1,242),(1,225),(1,227),(1,230),(2,125),(2,249),(2,252),(2,254),(2,255),(2,245),(2,189),(2,133),(3,11),(3,43),(3,107),(3,72),(3,90),(3,67),(4,79),(4,77),(4,0),(4,66),(5,100),(5,36),(5,164)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAAAA & 255, 0x5555 & 255, 129, 0x3C, 1, 128, 0xA5]:
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98,226,253,75,78,228]))
                    self.assertEqual(m.zmm[20], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 4: pack(S1)})
                    m.step(dec(mod, [98,226,253,203,78,228]))
                    self.assertEqual(m.zmm[20], model(S1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 15: pack(S1)})
                m.step(dec(mod, [98,66,253,207,78,255])); self.assertEqual(m.zmm[31], model(S1, OLD, 0xF0, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack(OLD), 8: pack(S2)})
                m.step(dec(mod, [98,66,253,73,78,240])); self.assertEqual(m.zmm[30], model(S2, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack(OLD), 9: pack(S1)})
                m.step(dec(mod, [98,66,253,77,78,201])); self.assertEqual(m.zmm[25], model(S1, OLD, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(S1)})
            m.step(dec(mod, [98,226,253,75,78,228])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(S1)})
            m.step(dec(mod, [98,226,253,203,78,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 4: pack(S2)})
            m.step(dec(mod, [98,226,253,75,78,228]))
            lanes = [(m.zmm[20] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0x7FF0000000000000)
            self.assertEqual(lanes[1], 0xFFF0000000000000)
            self.assertEqual(lanes[2], 0)
            self.assertEqual(lanes[3], 0xFFF8000000000000)
if __name__ == "__main__": unittest.main()
