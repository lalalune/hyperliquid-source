import math, struct, sys, unittest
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
    data = bytes(raw).ljust(16, bytes([0x90])); return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}; m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [4607182418800017408, 4616189618054758400, 4625196817309499392, 4598175219545276416, 4636737291354636288, 4589168020290535424, 4621256167635550208, 4611686018427387904]; OLD = [4621819117588971520, 4626322717216342016, 4629137466983448576, 4630826316843712512, 4632233691727265792, 4633641066610819072, 4634626229029306368, 4635329916471083008]; SPECIAL = [0, 9223372036854775808, 9218868437227405312, 13839561654909534208, 9219994337134247937, 18442240474082181120, 4607182418800017408, 4616189618054758400]
def rsqrt(bits):
    if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1): return bits | (1 << 51)
    value = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if value < 0: return 0xFFF8000000000000
    if value == 0: return ((bits >> 63) << 63) | 0x7FF0000000000000
    return struct.unpack("<Q", struct.pack("<d", 1.0 / math.sqrt(value)))[0]
def model(src, old, mask, z):
    return pack([rsqrt(src[l]) if mask >> l & 1 else (0 if z else old[l]) for l in range(8)])
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,253,74,78,209],2,17,2),([98,178,253,202,78,209],2,17,10),([98,18,253,207,78,255],15,31,15),([98,178,253,73,78,192],0,16,1),([98,50,253,75,78,204],9,20,3),([98,18,253,205,78,197],8,29,13),([98,178,253,78,78,251],7,19,6),([98,178,253,76,78,221],3,21,4),([98,50,253,74,78,230],12,22,2),([98,178,253,73,78,201],1,17,1),([98,146,253,73,78,232],5,24,1),([98,50,253,79,78,208],10,16,7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrsqrt14pd", ("x", a), ("x", b), 8, cc, 6))
                base = [98,178,253,74,78,209]; bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(1,186),(2,125),(2,252),(2,254),(2,255),(2,245),(2,249),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,76),(4,77),(4,79),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,255,0xAA,0x55,0x81,0x0F,0xF0,0x3C]:
                    for raw, z in [([98,178,253,74,78,209],0),([98,178,253,202,78,209],1)]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, z), hex(mask))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, z) & ((1 << 128) - 1))
                for raw, k, dest, srcidx, mask, z in [([98,18,253,207,78,255],7,15,31,255,1),([98,178,253,73,78,192],1,0,16,0x55,0),([98,50,253,75,78,204],3,9,20,0xAA,0),([98,18,253,205,78,197],5,8,29,255,1)]:
                    m = machine(mod, k={k: mask}, zmm={dest: pack(OLD), srcidx: pack(SRC)})
                    m.step(dec(mod, raw)); self.assertEqual(m.zmm[dest], model(SRC, OLD, mask, z))
                m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SPECIAL)})
                m.step(dec(mod, [98,178,253,74,78,209])); self.assertEqual(m.zmm[2], model(SPECIAL, OLD, 255, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98,178,253,74,78,209]))
            lanes = [struct.unpack("<d", struct.pack("<Q", (m.zmm[2] >> (64*i)) & ((1<<64)-1)))[0] for i in range(8)]
            self.assertEqual(lanes[:4], [1.0,0.5,0.25,2.0]); self.assertEqual(lanes[5], 4.0)
            self.assertAlmostEqual(lanes[4], 0.1); self.assertEqual(m.zmm[2], model(SRC, OLD, 255, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98,178,253,74,78,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98,178,253,202,78,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98,178,253,74,78,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1<<64)-1), rsqrt(SRC[7]))
            self.assertEqual(m.zmm[2] & ((1<<448)-1), pack(OLD) & ((1<<448)-1))
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SPECIAL)})
            m.step(dec(mod, [98,178,253,74,78,209]))
            got = [(m.zmm[2] >> (64*i)) & ((1<<64)-1) for i in range(8)]
            self.assertEqual(got, [0x7FF0000000000000,0xFFF0000000000000,0,0xFFF8000000000000,0x7FFC000000000001,0xFFF8000000000000,SRC[0],struct.unpack("<Q",struct.pack("<d",0.5))[0]])
if __name__ == "__main__": unittest.main()
