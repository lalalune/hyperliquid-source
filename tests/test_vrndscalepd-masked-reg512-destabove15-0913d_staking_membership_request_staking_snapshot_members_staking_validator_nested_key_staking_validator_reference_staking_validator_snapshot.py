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
S1 = [4602678819172646912, 13826050856027422720, 9221120237041090560, 18442240474082181120, 1, 4845873199050653696, 13837628693406821656, 0]
S2 = [4609434218613702656, 13832806255468478464, 4612248968380809216, 13836746905142427648, 9218868437227405313, 13824249416176474522, 4683220299150161609, 9223372036854775808]
OLD = [4622100592565682176, 13849765122815295488, 4629348573215981568, 13854215945884532736, 4632304060471443456, 13857048287837683712, 4634679005587439616, 13858710749418881024]
from fractions import Fraction as _Fr
def _rnd(bits64, imm):
    sign = bits64 >> 63; exp = (bits64 >> 52) & 0x7FF; frac = bits64 & 0xFFFFFFFFFFFFF
    if exp == 0x7FF: return bits64 | (1 << 51) if frac else bits64
    f = struct.unpack('<d', struct.pack('<Q', bits64))[0]
    m = imm >> 4; mode = 0 if imm & 4 else imm & 3
    scaled = _Fr(f) * (1 << m)
    fl = scaled.numerator // scaled.denominator; rem = scaled - fl
    if mode == 0: q = fl + (1 if rem > _Fr(1, 2) or (rem == _Fr(1, 2) and fl % 2) else 0)
    elif mode == 1: q = fl
    elif mode == 2: q = fl + (1 if rem else 0)
    else: q = fl + (1 if scaled < 0 and rem else 0)
    if q == 0: return sign << 63
    r = float(_Fr(q, 1 << m))
    assert _Fr(r) == _Fr(q, 1 << m), (bits64, imm)
    return struct.unpack('<Q', struct.pack('<d', r))[0]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(_rnd(s2[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 253, 74, 9, 204, 16], 17, ('x', 4), 258, 7), ([98, 227, 253, 202, 9, 204, 36], 17, ('x', 4), 586, 7), ([98, 35, 253, 207, 9, 252, 0], 31, ('x', 20), 15, 7), ([98, 227, 253, 73, 9, 192, 255], 16, ('x', 0), 4081, 7), ([98, 131, 253, 74, 9, 207, 78], 17, ('x', 31), 1250, 7), ([98, 35, 253, 75, 9, 192, 27], 24, ('x', 16), 435, 7), ([98, 67, 253, 205, 9, 201, 147], 25, ('x', 9), 2365, 7), ([98, 163, 253, 78, 9, 225, 39], 20, ('x', 17), 630, 7), ([98, 163, 253, 74, 9, 201, 177], 17, ('x', 17), 2834, 7), ([98, 3, 253, 76, 9, 244, 108], 30, ('x', 28), 1732, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrndscalepd", ("x", a), b, 64, cc, size))
                base = [98, 227, 253, 74, 9, 204, 16]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 245), (2, 189), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 8), (4, 10), (4, 11), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 74, 9, 204, 16]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x10), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x10) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 202, 9, 204, 36]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0x24), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 253, 74, 9, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0, 0xB1))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 253, 205, 9, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1, 0x93))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 253, 207, 9, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1, 0x00))
if __name__ == "__main__": unittest.main()
