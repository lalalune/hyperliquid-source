import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ripemd160_precompile_115  # noqa: E402
import risk_position_update115  # noqa: E402
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
MODULES = [ripemd160_precompile_115, risk_position_update115, staking_admission_gate115, staking_listed_set115, staking_membership_request115]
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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def approx(bits):
    sign, exp, frac = bits >> 31, (bits >> 23) & 0xFF, bits & 0x7FFFFF
    if exp == 0xFF and frac: return bits | 0x00400000
    if exp == 0xFF and not sign: return 0
    if exp == 0 and frac == 0: return 0xFF800000 if sign else 0x7F800000
    if sign: return 0xFFC00000
    val = struct.unpack("<f", struct.pack("<I", bits))[0]
    return fbits(1.0 / math.sqrt(val))
SRC = [fbits(v) for v in [1.0,4.0,0.25,16.0,100.0,0.01,2.0,9.0,0.5,3.0,1e10,1e-10,7.0,0.75,1234.5,2.5]]
OLD = [0x3F800000 + i for i in range(16)]
def model(src, old, mask, z):
    return pack32([approx(src[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
BASE = [98, 226, 125, 75, 78, 228]
BASEZ = [98, 226, 125, 203, 78, 228]
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 125, 75, 78, 228],20,('x',4),3), ([98, 226, 125, 203, 78, 228],20,('x',4),11), ([98, 226, 125, 73, 78, 192],16,('x',0),1), ([98, 66, 125, 207, 78, 255],31,('x',15),15), ([98, 66, 125, 77, 78, 201],25,('x',9),5), ([98, 194, 125, 202, 78, 214],18,('x',14),10), ([98, 226, 125, 78, 78, 207],17,('x',7),6), ([98, 66, 125, 73, 78, 240],30,('x',8),1), ([98, 194, 125, 204, 78, 221],19,('x',13),12), ([98, 98, 125, 74, 78, 229],28,('x',5),2), ([98, 194, 125, 79, 78, 251],23,('x',11),7), ([98, 98, 125, 203, 78, 218],27,('x',2),11)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrsqrt14ps", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE1),(1,0xE0),(1,0xE3),(1,0x82),(2,0xFD),(2,0x7C),(2,0x7E),(2,0x7F),(2,0x6D),(2,0x79),(3,0x40),(3,0x08),(3,0x28),(3,0x68),(3,0xC8),(3,0x43),(4,0x4C),(4,0x4D),(4,0x4F),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bb = list(BASE); bb[3] = 0x48; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 4: pack32(SRC)})
                    m.step(dec(mod, BASE))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 4: pack32(SRC)})
                    m.step(dec(mod, BASEZ))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(OLD), 15: pack32(SRC)})
                m.step(dec(mod, [98, 66, 125, 207, 78, 255])); self.assertEqual(m.zmm[31], model(SRC, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack32(OLD), 0: pack32(SRC)})
                m.step(dec(mod, [98, 226, 125, 73, 78, 192])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x5555, 0))
    def test_specials_and_anchors(self):
        special = [0x00000000,0x80000000,0x7F800000,0xFF800000,0xBF800000,0x7FC00000,0x7F800001,0x00000001,0x007FFFFF,0x3F800000,0x40800000,0x3E800000,0x00800000,0x7F7FFFFF,0xFFC00000,0xFF800001]
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 4: pack32(special)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], model(special, OLD, ALL, 0))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], 0x7F800000); self.assertEqual(lanes[1], 0xFF800000)
            self.assertEqual(lanes[2], 0); self.assertEqual(lanes[3], 0xFFC00000)
            self.assertEqual(lanes[4], 0xFFC00000); self.assertEqual(lanes[5], 0x7FC00000)
            self.assertEqual(lanes[6], 0x7FC00001); self.assertEqual(lanes[9], 0x3F800000)
            self.assertEqual(lanes[10], 0x3F000000); self.assertEqual(lanes[11], 0x40000000)
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, BASEZ)); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, BASE))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, approx(SRC[15]))
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
