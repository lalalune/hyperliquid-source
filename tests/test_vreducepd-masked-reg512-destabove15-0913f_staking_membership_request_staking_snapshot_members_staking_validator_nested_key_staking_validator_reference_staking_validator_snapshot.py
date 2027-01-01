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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [4614256656552045848, 13836183955189006336, 9223372036854775809, 4683220299150161609, 9094988921128908188, 9341994084744098649, 4611686018427387904, 13823799056213737472]
S2 = [4610560118520545280, 13833932155375321088, 9218868437227405312, 18442240474082181120, 9221120237041090561, 9219994337134247937, 0, 9223372036854775808]
OLD = [4622100592565682176, 13849765122815295488, 4629172651355537408, 13854207149791510528, 4632304060471443456, 13857048287837683712, 4634635025122328576, 13858706351372369920]
from fractions import Fraction as _Fr
def _to_f64(fr, mode):
    if fr == 0: return (1 << 63) if mode == 1 else 0
    s = 1 if fr < 0 else 0; a = -fr if s else fr
    e = a.numerator.bit_length() - a.denominator.bit_length()
    while _Fr(2) ** e > a: e -= 1
    while _Fr(2) ** (e + 1) <= a: e += 1
    shift = 1074 if e < -1022 else 52 - e
    q = a * _Fr(2) ** shift
    n = q.numerator // q.denominator; r = q - n
    if mode == 0: up = r > _Fr(1, 2) or (r == _Fr(1, 2) and n % 2 == 1)
    elif mode == 1: up = bool(s and r)
    elif mode == 2: up = bool(not s and r)
    else: up = False
    n += 1 if up else 0
    if e < -1022: return (s << 63) | n
    if n >> 53: n >>= 1; e += 1
    return (s << 63) | ((e + 1023) << 52) | (n & ((1 << 52) - 1))
def _reduce(bits64, imm):
    exp = (bits64 >> 52) & 0x7FF; frac = bits64 & ((1 << 52) - 1)
    if exp == 0x7FF: return (bits64 | (1 << 51)) if frac else 0
    f = struct.unpack('<d', struct.pack('<Q', bits64))[0]
    # exact value: float is exact, Fraction(float) is exact
    val = _Fr(f) if f != 0 else _Fr(0)
    mode = 0 if imm & 4 else imm & 3
    scaled = val * (1 << (imm >> 4))
    fl = scaled.numerator // scaled.denominator; rem = scaled - fl
    if mode == 1: rnd = fl
    elif mode == 2: rnd = fl + (1 if rem else 0)
    elif mode == 3: rnd = fl + (1 if rem and scaled < 0 else 0)
    else: rnd = fl + (1 if rem > _Fr(1, 2) or (rem == _Fr(1, 2) and fl % 2 == 1) else 0)
    return _to_f64(val - _Fr(rnd, 1 << (imm >> 4)), mode)
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(_reduce(s2[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 253, 74, 86, 204, 17], 17, ('x', 4), 274, 7), ([98, 227, 253, 202, 86, 204, 34], 17, ('x', 4), 554, 7), ([98, 35, 253, 207, 86, 252, 0], 31, ('x', 20), 15, 7), ([98, 227, 253, 73, 86, 192, 255], 16, ('x', 0), 4081, 7), ([98, 131, 253, 74, 86, 207, 78], 17, ('x', 31), 1250, 7), ([98, 35, 253, 75, 86, 192, 27], 24, ('x', 16), 435, 7), ([98, 67, 253, 205, 86, 201, 148], 25, ('x', 9), 2381, 7), ([98, 163, 253, 78, 86, 225, 39], 20, ('x', 17), 630, 7), ([98, 163, 253, 74, 86, 201, 179], 17, ('x', 17), 2866, 7), ([98, 3, 253, 76, 86, 244, 108], 30, ('x', 28), 1732, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vreducepd", ("x", a), b, 64, cc, size))
                base = [98, 227, 253, 74, 86, 204, 17]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 245), (2, 189), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 87), (4, 85), (4, 40), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 74, 86, 204, 17]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x11), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x11) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 202, 86, 204, 34]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0x22), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 253, 74, 86, 201, 179]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0, 0xB3))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 253, 205, 86, 201, 148]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1, 0x94))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 253, 207, 86, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1, 0x00))
if __name__ == "__main__": unittest.main()
