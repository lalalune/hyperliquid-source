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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [3212836864, 1073741824, 1065517056, 4288675840, 2141192192, 32768, 2147483649, 1258291201, 1051372203, 3259498496, 2139029504, 8388609, 4286578687, 1065320448, 1107296256, 0]
S2 = [1065353216, 3221225472, 0, 2147483648, 2139095040, 4286578688, 2143289344, 2139095041, 1, 2155872255, 1065385984, 1065451520, 2139095039, 1036831949, 8388608, 1069547520]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975, 40976, 40977, 40978, 40979, 40980, 40981, 40982, 40983, 40984, 40985, 40986, 40987, 40988, 40989, 40990, 40991]
def cvt(bits):
    # Independent model: exact rational rounding to the BF16 grid.
    from fractions import Fraction
    sign = bits >> 31; exp = bits >> 23 & 0xFF; frac = bits & 0x7FFFFF
    if exp == 0:
        return sign << 15
    if exp == 0xFF:
        return (bits >> 16 | 0x0040) if frac else bits >> 16
    value = Fraction((1 << 23) | frac, 1 << 23) * Fraction(2) ** (exp - 127)
    # BF16 neighbours are multiples of 2^(exp-127-7) in this binade,
    # with the top neighbour possibly the next binade / infinity.
    step = Fraction(2) ** (exp - 127 - 7)
    q = value / step
    lo = q.numerator // q.denominator
    rem = q - lo
    if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and lo % 2 == 1):
        lo += 1
    if lo == 256:
        return sign << 15 | (exp + 1) << 7
    return sign << 15 | exp << 7 | (lo - 128)
def model(src1, src2, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1:
            out.append(cvt(src2[i] if i < 16 else src1[i - 16]))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack16(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 87, 74, 114, 204], 17, ('x', 4), 82, 6), ([98, 226, 87, 202, 114, 204], 17, ('x', 4), 90, 6), ([98, 2, 95, 199, 114, 255], 31, ('x', 31), 335, 6), ([98, 226, 127, 73, 114, 192], 16, ('x', 0), 1, 6), ([98, 130, 7, 66, 114, 207], 17, ('x', 31), 498, 6), ([98, 34, 127, 67, 114, 192], 24, ('x', 16), 259, 6), ([98, 34, 55, 205, 114, 201], 25, ('x', 17), 157, 6), ([98, 162, 119, 70, 114, 225], 20, ('x', 17), 278, 6), ([98, 162, 87, 74, 114, 201], 17, ('x', 17), 82, 6), ([98, 226, 119, 66, 114, 204], 17, ('x', 4), 274, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtne2ps2bf16", ("x", a), b, 64, cc, size))
                base = [98, 226, 87, 74, 114, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 215), (2, 83), (2, 84), (2, 85), (2, 86), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 115), (4, 113), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 252645135, 8589934591, 1099511627775, 4294901760, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack16(OLD) | (0xFF << 512), 5: pack32(S1), 4: pack32(S2)})
                    m.step(dec(mod, [98, 226, 87, 74, 114, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack16(OLD) | (0xFF << 512), 5: pack32(S1), 4: pack32(S2)})
                    m.step(dec(mod, [98, 226, 87, 202, 114, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                # alias dest == second source
                m = machine(mod, k={2: 0xFFFFFFFF}, zmm={17: pack32(S2), 5: pack32(S1)})
                m.step(dec(mod, [98, 162, 87, 74, 114, 201]))
                self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFFFFFFFF, 0))
                # alias dest == first source
                m = machine(mod, k={2: 0xFFFFFFFF}, zmm={17: pack32(S1), 4: pack32(S2)})
                m.step(dec(mod, [98, 226, 119, 66, 114, 204]))
                self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFFFFFFFF, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack16(OLD), 9: pack32(S1), 17: pack32(S2)})
                m.step(dec(mod, [98, 34, 55, 205, 114, 201]))
                self.assertEqual(m.zmm[25], model(S1, S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack32(S2), 20: pack32(S1)})
                m.step(dec(mod, [98, 2, 95, 199, 114, 255]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xf0f0f0f0, 1))
    def test_anchors(self):
        # Low 16 words come from the second source, high 16 from
        # the first source; explicit conversion anchors.
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={17: pack16(OLD), 5: pack32(S1), 4: pack32(S2)})
            m.step(dec(mod, [98, 226, 87, 74, 114, 204]))
            words = [m.zmm[17] >> (16 * i) & 0xFFFF for i in range(32)]
            self.assertEqual(words[:16], [16256, 49152, 0, 32768, 32640, 65408, 32704, 32704, 0, 32768, 16256, 16258, 32640, 15821, 128, 16320])
            self.assertEqual(words[16:], [49024, 16384, 16258, 65504, 32736, 0, 32768, 19200, 16043, 49736, 32639, 128, 65408, 16256, 16896, 0])
if __name__ == "__main__": unittest.main()
