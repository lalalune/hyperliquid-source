import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_blake2f_compress115  # noqa: E402
import fees_credit_caller_115  # noqa: E402
import funding_premium115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
MODULES = [evm_blake2f_compress115, fees_credit_caller_115, funding_premium115, hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115]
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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC1 = [1086324736, 3239051264, 1069547520, 2147483648, 2139095040, 4286578688, 2143289344, 1900671690]
SRC2 = [1077936128, 1073741824, 3217031168, 2147483648, 4286578688, 3212836864, 1073741824, 1900671690]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224]
def add_lane(a_bits, b_bits):
    fa = struct.unpack("<f", struct.pack("<I", a_bits))[0]
    fb = struct.unpack("<f", struct.pack("<I", b_bits))[0]
    s = fa + fb
    if s != s: return 0x7FC00000
    try: return struct.unpack("<I", struct.pack("<f", s))[0]
    except OverflowError: return (0x80000000 if s < 0 else 0) | 0x7F800000
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(add_lane(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg256DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98,225,92,34,88,204],17,('x',4),322,6),([98,225,92,162,88,204],17,('x',4),330,6),([98,225,124,33,88,192],16,('x',0),257,6),([98,65,4,167,88,255],31,('x',15),511,6),([98,65,20,37,88,193],24,('x',9),469,6),([98,225,116,35,88,226],20,('x',2),275,6),([98,193,52,164,88,211],18,('x',11),412,6),([98,225,108,38,88,255],23,('x',7),294,6),([98,65,76,161,88,230],28,('x',14),361,6),([98,193,12,39,88,216],19,('x',8),487,6),([98,97,84,162,88,211],26,('x',3),346,6),([98,65,36,37,88,244],30,('x',12),437,6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaddps", ("x", a), b, 8, cc, size))
                base = [98,225,92,34,88,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,223),(2,220),(2,88),(2,93),(2,94),(2,95),(3,2),(3,66),(3,50),(3,42),(3,32),(4,92),(4,0),(4,23),(5,140),(5,12),(5,76)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xDEAD << 256), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,92,34,88,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,92,162,88,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,4,167,88,255]))
                self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,124,33,88,192]))
                self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [98,65,20,37,88,193]))
                self.assertEqual(m.zmm[24], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={2: 255}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,116,34,88,204]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 255, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,116,34,88,204]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,34,88,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0x41100000)   # 6+3 = 9.0
            self.assertEqual(lanes[1], 0xC0E00000)   # -9+2 = -7.0
            self.assertEqual(lanes[2], 0x00000000)   # 1.5-1.5 = +0
            self.assertEqual(lanes[3], 0x80000000)   # -0 + -0 = -0
            self.assertEqual(lanes[4], 0x7FC00000)   # Inf + -Inf = NaN
            self.assertEqual(lanes[5], 0xFF800000)   # -Inf + -1 = -Inf
            self.assertEqual(lanes[6], 0x7FC00000)   # NaN + 2 = NaN
            self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, 255, 0))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,34,88,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,162,88,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 128}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,34,88,204]))
            self.assertEqual(m.zmm[17] & ((1 << 224) - 1), pack(OLD) & ((1 << 224) - 1))
if __name__ == "__main__": unittest.main()
