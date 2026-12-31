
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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def packbits(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def packf(vals): return packbits([fbits(v) for v in vals])

SRC1 = [2.0, -1.5, 0.5, 3.25, -0.25, 10.0, 1.5, -2.0]
SRC2 = [3.0, 2.0, -4.0, 0.5, 8.0, 0.25, -1.5, 0.75]
OLD = [4.0, 0.5, 1.0, -0.625, 2.0, -1.0, 0.25, 5.0]
# 231 role order: dest = SRC1 * SRC2 + OLD, fused, single rounding.
# These values are exact in float32 and in double, so the exact
# Fraction model below rounds identically to the fused result.
def model(src1, src2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            exact = Fraction(src1[i]) * Fraction(src2[i]) + Fraction(old[i])
            out.append(fbits(float(exact)))
        elif z: out.append(0)
        else: out.append(fbits(old[i]))
    return packbits(out)

class MaskedReg256DestAbove15Vfmadd231ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0xB8, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0x65, 0xA7, 0xB8, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0xB8, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x65, 0xAA, 0xB8, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x1D, 0x22, 0xB8, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x05, 0x2B, 0xB8, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0x3D, 0xAD, 0xB8, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x05, 0x26, 0xB8, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ([0x62, 0xA2, 0x7D, 0x22, 0xB8, 0xCA], 17, ("x", 18), 16 | 2 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vfmadd231ps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0xB8, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x98), (4, 0xA8), (4, 0x9C), (4, 0xB9), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, ymm={17: packf(OLD) | (0xFF << 256), 3: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xB8, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packf(OLD) | (0xFF << 256), 3: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0xB8, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                # exact lane values pin the 231 roles and signs:
                # 2*3+4=10, -1.5*2+0.5=-2.5, 0.5*-4+1=-1,
                # 3.25*0.5-0.625=1, -0.25*8+2=+0, 10*0.25-1=1.5,
                # 1.5*-1.5+0.25=-2, -2*0.75+5=3.5
                m = machine(mod, k={2: 0xFF}, ymm={17: packf(OLD), 3: packf(SRC1), 4: packf(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xB8, 0xCC]))
                self.assertEqual(m.zmm[17], packf([10.0, -2.5, -1.0, 1.0, 0.0, 1.5, -2.0, 3.5]))
                # fused single rounding: (1+2^-23)^2 - (1+2^-22)
                # = 2^-46 exactly; an unfused mul then add gives 0
                old_bits = [fbits(v) for v in OLD]; old_bits[0] = 0xBF800002
                s1_bits = [fbits(v) for v in SRC1]; s1_bits[0] = 0x3F800001
                s2_bits = [fbits(v) for v in SRC2]; s2_bits[0] = 0x3F800001
                m = machine(mod, k={2: 0xFF}, ymm={17: packbits(old_bits), 3: packbits(s1_bits), 4: packbits(s2_bits)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xB8, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0x28800000)
                # specials in lane 0: inf*0 -> NaN, finite + -inf
                # old -> -inf, overflow -> +inf, -0*2 + -0 -> -0,
                # -0*2 + +0 -> +0
                for s1b, s2b, oldb, want in [(0x7F800000, 0, fbits(1.0), 0x7FC00000),
                                             (fbits(2.0), fbits(3.0), 0xFF800000, 0xFF800000),
                                             (fbits(3.0e38), fbits(2.0), 0, 0x7F800000),
                                             (0x80000000, fbits(2.0), 0x80000000, 0x80000000),
                                             (0x80000000, fbits(2.0), 0, 0)]:
                    ob = [fbits(v) for v in OLD]; ob[0] = oldb
                    a1 = [fbits(v) for v in SRC1]; a1[0] = s1b
                    a2 = [fbits(v) for v in SRC2]; a2[0] = s2b
                    m = machine(mod, k={2: 0xFF}, ymm={17: packbits(ob), 3: packbits(a1), 4: packbits(a2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xB8, 0xCC]))
                    self.assertEqual(m.zmm[17] & 0xFFFFFFFF, want, hex(s1b))
                # destination aliasing src1: src1 is old dest, read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packf(SRC1), 4: packf(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0xB8, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
                # destination aliasing src2
                m = machine(mod, k={2: 0x55}, ymm={17: packf(SRC2), 3: packf(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x2A, 0xB8, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packf(OLD), 8: packf(SRC1), 9: packf(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0xAD, 0xB8, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
