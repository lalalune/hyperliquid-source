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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [1065353216, 1073741824, 1056964608, 1090519040, 3238002688, 0, 2147483648, 2139095040, 4286578688, 2143289345, 2139095041, 1, 4194304, 2139095039, 1050253722, 3217031168]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def getmant(v, imm8):
    # Independent model: exact rational mantissa via Fraction.
    from fractions import Fraction
    sc = imm8 >> 2 & 3; interv = imm8 & 3
    sign = v >> 31; e = v >> 23 & 0xFF; f = v & 0x007FFFFF
    if e == 0xFF and f: return v | 0x00400000
    if e == 0xFF or (e == 0 and not f):
        if sign and e == 0xFF and sc >= 2: return 0xFFC00000
        return (0 if sc & 1 else sign) << 31 | 0x3F800000
    if sign and sc >= 2: return 0xFFC00000
    if e == 0:
        mant = Fraction(f, 1 << 23); exp = -126
        while mant < 1: mant *= 2; exp -= 1
    else:
        mant = Fraction((1 << 23) + f, 1 << 23); exp = e - 127
    if interv == 1 and exp & 1: mant /= 2
    elif interv == 2: mant /= 2
    elif interv == 3 and mant >= Fraction(3, 2): mant /= 2
    out = struct.unpack("<I", struct.pack("<f", float(mant)))[0]
    return (0 if sc == 1 else sign) << 31 | out
def model(src, old, mask, z, imm8=0):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(getmant(src[lane], imm8))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 125, 74, 38, 210, 0], 2, ('x', 18), 2, 7), ([98, 179, 125, 202, 38, 210, 15], 2, ('x', 18), 250, 7), ([98, 19, 125, 207, 38, 255, 7], 15, ('x', 31), 127, 7), ([98, 179, 125, 73, 38, 192, 0], 0, ('x', 16), 1, 7), ([98, 51, 125, 75, 38, 204, 5], 9, ('x', 20), 83, 7), ([98, 19, 125, 205, 38, 197, 10], 8, ('x', 29), 173, 7), ([98, 179, 125, 78, 38, 251, 3], 7, ('x', 19), 54, 7), ([98, 179, 125, 76, 38, 221, 12], 3, ('x', 21), 196, 7), ([98, 51, 125, 74, 38, 230, 9], 12, ('x', 22), 146, 7), ([98, 179, 125, 73, 38, 201, 6], 1, ('x', 17), 97, 7), ([98, 147, 125, 73, 38, 232, 2], 5, ('x', 24), 33, 7), ([98, 51, 125, 79, 38, 208, 11], 10, ('x', 16), 183, 7), ([98, 179, 125, 74, 38, 210, 240], 2, ('x', 18), 3842, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetmantps", ("x", a), b, 16, cc, size))
                base = [98, 179, 125, 74, 38, 210, 0]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 180), (1, 176), (1, 182), (1, 186), (2, 124), (2, 126), (2, 127), (2, 253), (2, 117), (2, 121), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 37), (4, 39), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm8 in range(16):
                    for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, [98, 179, 125, 74, 38, 210, imm8]))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, imm8), (imm8, hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, imm8) & ((1 << 128) - 1), (imm8, hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, [98, 179, 125, 202, 38, 210, imm8]))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, imm8), (imm8, hex(mask)))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 207, 38, 255, 7]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1, 7))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 73, 38, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 51, 125, 75, 38, 204, 5]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0, 5))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 205, 38, 197, 10]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1, 10))
    def test_anchors(self):
        for mod in MODULES:
            def lanes_of(imm8):
                m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 74, 38, 210, imm8]))
                return [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes_of(0), [0x3F800000, 0x3F800000, 0x3F800000, 0x3F800000, 0xBF800000, 0x3F800000, 0xBF800000, 0x3F800000, 0xBF800000, 0x7FC00001, 0x7FC00001, 0x3F800000, 0x3F800000, 0x3FFFFFFF, 0x3F99999A, 0xBFC00000])
            self.assertEqual(lanes_of(1)[1], 0x3F000000)
            self.assertEqual(lanes_of(1)[0], 0x3F800000)
            self.assertEqual(lanes_of(1)[13], 0x3F7FFFFF)
            self.assertEqual(lanes_of(2)[0], 0x3F000000)
            self.assertEqual(lanes_of(2)[5], 0x3F800000)
            self.assertEqual(lanes_of(2)[6], 0xBF800000)
            self.assertEqual(lanes_of(3)[15], 0xBF400000)
            self.assertEqual(lanes_of(3)[14], 0x3F99999A)
            self.assertEqual(lanes_of(4)[4], 0x3F800000)
            self.assertEqual(lanes_of(4)[6], 0x3F800000)
            self.assertEqual(lanes_of(8)[4], 0xFFC00000)
            self.assertEqual(lanes_of(8)[6], 0xBF800000)
            self.assertEqual(lanes_of(8)[8], 0xFFC00000)
            self.assertEqual(lanes_of(12)[6], 0x3F800000)
            self.assertEqual(lanes_of(15)[4], 0xFFC00000)
            self.assertEqual(lanes_of(15)[9], 0x7FC00001)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 38, 210, 0])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 202, 38, 210, 0])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 38, 210, 0]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0xBFC00000)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
