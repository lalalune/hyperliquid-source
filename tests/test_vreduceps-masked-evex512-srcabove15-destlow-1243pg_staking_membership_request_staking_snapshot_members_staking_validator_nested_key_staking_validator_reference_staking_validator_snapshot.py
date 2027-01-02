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
def pack_f(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
def pack_bits(vals):
    out = 0
    for i, v in enumerate(vals): out |= v << (32 * i)
    return out
def unpack_f(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
def unpack_bits(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
SRC = [1.375, -2.625, 4.125, 0.375, -0.625, 3.0, -7.75, 0.25, -1.0, 16.625, -0.375, 2.125, -64.375, 0.0625, 9.875, -5.5]
SRCB = [0.875, -1.25, 7.625, -3.375, 12.5, -0.125, 5.75, -9.625, 2.5, -4.875, 0.625, -16.25, 33.375, -2.75, 6.125, -0.9375]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0, 900.5, -1000.0, 1100.25, -1200.5, 1300.0, -1400.75, 1500.5, -1600.0]
def model_lane(x, imm8):
    # Independent exact model: x is an exact dyadic float here.
    m = imm8 >> 4; mode = 0 if imm8 & 4 else imm8 & 3
    xf = Fraction(x); scaled = xf * (1 << m)
    fl = scaled.numerator // scaled.denominator; rem = scaled - fl
    if rem == 0: r = fl
    elif mode == 1: r = fl
    elif mode == 2: r = fl + 1
    elif mode == 3: r = fl + 1 if scaled < 0 else fl
    else: r = fl + 1 if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and fl & 1) else fl
    diff = xf - Fraction(r, 1 << m)
    if diff == 0: return -0.0 if mode == 1 else 0.0
    return float(diff)
def model(src, old, mask, z, imm8):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(model_lane(src[lane], imm8))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f(out)
ALL = (1 << 16) - 1
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,125,74,86,209,18], 2, ('x', 17), 290), ([98,179,125,202,86,209,18], 2, ('x', 17), 298), ([98,19,125,207,86,255,255], 15, ('x', 31), 4095), ([98,179,125,73,86,192,0], 0, ('x', 16), 1), ([98,51,125,75,86,204,33], 9, ('x', 20), 531), ([98,19,125,205,86,197,52], 8, ('x', 29), 845), ([98,179,125,78,86,251,5], 7, ('x', 19), 86), ([98,179,125,76,86,221,162], 3, ('x', 21), 2596), ([98,51,125,74,86,230,16], 12, ('x', 22), 258), ([98,179,125,73,86,201,131], 1, ('x', 17), 2097), ([98,147,125,73,86,232,64], 5, ('x', 24), 1025), ([98,51,125,79,86,208,124], 10, ('x', 16), 1991)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vreduceps", ("x", a), b, 4, cc, 7))
                base = [98,179,125,74,86,209,18]
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,176),(1,191),(2,253),(2,117),(2,121),(2,124),(2,126),(2,127),(3,72),(3,90),(3,66),(3,42),(3,10),(3,106),(4,87),(4,85),(4,0),(5,17),(5,145),(5,81)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
                    m.step(dec(mod, [98,179,125,74,86,209,18]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 0x12), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 0x12) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
                    m.step(dec(mod, [98,179,125,202,86,209,18]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 0x12), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f(OLD), 31: pack_f(SRCB)})
                m.step(dec(mod, [98,19,125,207,86,255,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1, 0xFF))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f(OLD), 16: pack_f(SRC)})
                m.step(dec(mod, [98,179,125,73,86,192,0])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0, 0x00))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f(OLD), 20: pack_f(SRCB)})
                m.step(dec(mod, [98,51,125,75,86,204,33])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAAAA, 0, 0x21))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f(OLD), 29: pack_f(SRC)})
                m.step(dec(mod, [98,19,125,205,86,197,52])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1, 0x34))
    def test_anchors(self):
        for mod in MODULES:
            # imm8 0x12: M=1, ceil to a multiple of 0.5, diff = x - rounded
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
            m.step(dec(mod, [98,179,125,74,86,209,18]))
            self.assertEqual(unpack_f(m.zmm[2]), [-0.125, -0.125, -0.375, -0.125, -0.125, 0.0, -0.25, -0.25, 0.0, -0.375, -0.375, -0.375, -0.375, -0.4375, -0.125, 0.0])
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
            m.step(dec(mod, [98,179,125,74,86,209,18])); self.assertEqual(m.zmm[2], pack_f(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
            m.step(dec(mod, [98,179,125,202,86,209,18])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
            m.step(dec(mod, [98,179,125,74,86,209,18]))
            self.assertEqual(unpack_f(m.zmm[2]), [OLD[0], -0.125, OLD[2], -0.125, OLD[4], 0.0, OLD[6], -0.25, OLD[8], -0.375, OLD[10], -0.375, OLD[12], -0.4375, OLD[14], 0.0])
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
            m.step(dec(mod, [98,179,125,74,86,209,18]))
            self.assertEqual(unpack_f(m.zmm[2]), OLD[:15] + [0.0])
            # imm8 0x00: M=0 nearest-even to integer (ties: 1.5->2, 2.5->2, -1.5->-2)
            m = machine(mod, k={1: ALL}, zmm={0: pack_f(OLD), 16: pack_f([1.5, 2.5, -1.5, 3.25, -3.75, 0.5, -0.5, 100.0] + SRC[8:])})
            m.step(dec(mod, [98,179,125,73,86,192,0]))
            self.assertEqual(unpack_f(m.zmm[0])[:8], [-0.5, 0.5, 0.5, 0.25, 0.25, 0.5, -0.5, 0.0])
    def test_specials(self):
        src_bits = [0x7F800001, 0xFFC12345, 0x7F800000, 0xFF800000, 0x00000000, 0x80000000, 0x00000001, 0x80000001, 0x3FC00000, 0xBFC00000, 0x40200000, 0xC0200000, 0x00000003, 0x7F7FFFFF, 0x3F800001, 0xBF800001]
        # imm8 0x00 nearest M=0: SNaN quieted, QNaN kept, inf->+0, zeros->+0,
        # subnormals unchanged, 1.5->-0.5, -1.5->0.5, 2.5->0.5, -2.5->-0.5,
        # max finite is an integer so diff +0, 1+2^-23 -> 2^-23, -(1+2^-23) -> -2^-23
        expected = [0x7FC00001, 0xFFC12345, 0, 0, 0, 0, 0x00000001, 0x80000001, 0xBF000000, 0x3F000000, 0x3F000000, 0xBF000000, 0x00000003, 0, 0x34000000, 0xB4000000]
        for mod in MODULES:
            m = machine(mod, k={1: ALL}, zmm={0: pack_f(OLD), 16: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,125,73,86,192,0]))
            self.assertEqual(unpack_bits(m.zmm[0]), expected)
            # imm8 0x01 floor M=0: exact-zero diffs are -0, 1.5->0.5, -1.5->0.5
            m = machine(mod, k={1: ALL}, zmm={0: pack_f(OLD), 16: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,125,73,86,192,1]))
            got = unpack_bits(m.zmm[0])
            self.assertEqual(got[4], 0x80000000); self.assertEqual(got[5], 0x80000000)
            self.assertEqual(got[8], 0x3F000000); self.assertEqual(got[9], 0x3F000000)
            self.assertEqual(got[13], 0x80000000)
            # imm8 0x02 ceil M=0: min subnormal rounds up to 1, diff rounds
            # toward +inf to -(1-2^-24); 1.5->-0.5
            m = machine(mod, k={1: ALL}, zmm={0: pack_f(OLD), 16: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,125,73,86,192,2]))
            got = unpack_bits(m.zmm[0])
            self.assertEqual(got[6], 0xBF7FFFFF); self.assertEqual(got[8], 0xBF000000)
            self.assertEqual(got[4], 0)
            # imm8 0x04: bit2 selects MXCSR (nearest), same as imm8 0x00 here
            m = machine(mod, k={1: ALL}, zmm={0: pack_f(OLD), 16: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,125,73,86,192,4]))
            self.assertEqual(unpack_bits(m.zmm[0]), expected)
if __name__ == "__main__": unittest.main()
