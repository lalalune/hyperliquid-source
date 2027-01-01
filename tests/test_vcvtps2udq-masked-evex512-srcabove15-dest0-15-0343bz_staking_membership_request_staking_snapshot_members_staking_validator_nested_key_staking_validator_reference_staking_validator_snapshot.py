import struct, sys, unittest
from fractions import Fraction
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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [1065353216, 1075838976, 3217031168, 1056964608, 3204448256, 2139095040, 4286578688, 2143289345, 2139095041, 1080033280, 1333788671, 1, 3223322624, 3212836864, 1333788672, 2147483648]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def cvt(a):
    # Independent exact model: float32 value as a Fraction,
    # round half to even by hand, indefinite on NaN/Inf/overflow.
    if a & 0x7F800000 == 0x7F800000: return 0x80000000
    x = Fraction(struct.unpack("<f", struct.pack("<I", a))[0])
    n = x.numerator // x.denominator
    rem = x - n
    if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and n % 2): n += 1
    if n > 4294967295 or n < 0: return 0x80000000
    return n & ((1 << 32) - 1)
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(cvt(src[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 124, 74, 121, 210], 2, ('x', 18), 2, 6), ([98, 177, 124, 202, 121, 210], 2, ('x', 18), 10, 6), ([98, 17, 124, 207, 121, 255], 15, ('x', 31), 15, 6), ([98, 177, 124, 73, 121, 192], 0, ('x', 16), 1, 6), ([98, 49, 124, 75, 121, 204], 9, ('x', 20), 3, 6), ([98, 17, 124, 205, 121, 197], 8, ('x', 29), 13, 6), ([98, 177, 124, 78, 121, 251], 7, ('x', 19), 6, 6), ([98, 177, 124, 76, 121, 221], 3, ('x', 21), 4, 6), ([98, 49, 124, 74, 121, 230], 12, ('x', 22), 2, 6), ([98, 177, 124, 73, 121, 201], 1, ('x', 17), 1, 6), ([98, 145, 124, 73, 121, 232], 5, ('x', 24), 1, 6), ([98, 49, 124, 79, 121, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtps2udq", ("x", a), b, 16, cc, size))
                base = [98, 177, 124, 74, 121, 210]
                bad = []
                for idx, val in [(1, 178), (1, 179), (1, 176), (1, 241), (1, 161), (2, 125), (2, 126), (2, 127), (2, 252), (2, 116), (2, 120), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 120), (4, 122), (4, 91), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 177, 124, 74, 121, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 177, 124, 202, 121, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 124, 207, 121, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 124, 73, 121, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 49, 124, 75, 121, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 124, 205, 121, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[0], 1)  # 1.0
            self.assertEqual(lanes[1], 2)  # 2.5 ties to even
            self.assertEqual(lanes[2], 0x80000000)  # -1.5 ties to -2, below range indefinite
            self.assertEqual(lanes[3], 0)  # 0.5 ties to even
            self.assertEqual(lanes[4], 0)  # -0.5 ties to even
            self.assertEqual(lanes[5], 0x80000000)  # +Inf indefinite
            self.assertEqual(lanes[6], 0x80000000)  # -Inf indefinite
            self.assertEqual(lanes[7], 0x80000000)  # QNaN indefinite
            self.assertEqual(lanes[8], 0x80000000)  # SNaN indefinite
            self.assertEqual(lanes[9], 4)  # 3.5 ties to even
            self.assertEqual(lanes[10], 4294967040)  # largest float32 below 2^32
            self.assertEqual(lanes[11], 0)  # smallest denormal
            self.assertEqual(lanes[12], 0x80000000)  # -2.5 ties to -2, below range indefinite
            self.assertEqual(lanes[13], 0x80000000)  # -1.0 below range indefinite
            self.assertEqual(lanes[14], 0x80000000)  # 2^32 overflow indefinite
            self.assertEqual(lanes[15], 0)  # -0.0
            self.assertEqual(m.zmm[2], model(SRC, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 202, 121, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 210]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
