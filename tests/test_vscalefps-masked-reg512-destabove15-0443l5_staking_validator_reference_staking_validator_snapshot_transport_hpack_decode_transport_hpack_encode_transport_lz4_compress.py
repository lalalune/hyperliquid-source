import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]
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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [1069547520, 3222274048, 0, 2147483648, 2139095040, 4286578688, 2143289344, 1077936128, 3214934016, 1056964608, 1149239296, 3179282432, 1900671690, 228737632, 1075838976, 3236954112]
S2 = [1073741824, 3217031168, 1081711002, 3204448256, 1073741824, 3221225472, 1065353216, 2139095040, 4286578688, 3226258637, 1063675494, 3220386611, 1092616192, 3240099840, 2143289344, 0]
OLD = [4294967295, 4278124286, 4261281277, 4244438268, 4227595259, 4210752250, 4193909241, 4177066232, 4160223223, 4143380214, 4126537205, 4109694196, 4092851187, 4076008178, 4059165169, 4042322160]
def scalef(ab, bb):
    a = struct.unpack("<f", struct.pack("<I", ab))[0]
    b = struct.unpack("<f", struct.pack("<I", bb))[0]
    sign = ab & 0x80000000
    if a != a or b != b: return 0x7FC00000
    if a in (math.inf, -math.inf): return 0x7FC00000 if b == -math.inf else ab
    if a == 0.0: return 0x7FC00000 if b == math.inf else ab
    if b == math.inf: return sign | 0x7F800000
    if b == -math.inf: return sign
    e = math.floor(b)
    if e > 300: return sign | 0x7F800000
    if e < -300: return sign
    try: return struct.unpack("<I", struct.pack("<f", math.ldexp(a, e)))[0]
    except OverflowError: return sign | 0x7F800000
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(scalef(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 85, 74, 44, 204], 17, ('x', 4), 82, 6), ([98, 226, 85, 202, 44, 204], 17, ('x', 4), 90, 6), ([98, 34, 125, 199, 44, 252], 31, ('x', 20), 271, 6), ([98, 226, 117, 65, 44, 192], 16, ('x', 0), 273, 6), ([98, 130, 85, 74, 44, 207], 17, ('x', 31), 82, 6), ([98, 34, 125, 67, 44, 192], 24, ('x', 16), 259, 6), ([98, 66, 53, 205, 44, 201], 25, ('x', 9), 157, 6), ([98, 162, 117, 70, 44, 225], 20, ('x', 17), 278, 6), ([98, 162, 117, 66, 44, 201], 17, ('x', 17), 274, 6), ([98, 2, 101, 76, 44, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefps", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 74, 44, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 43), (4, 45), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 74, 44, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 202, 44, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 117, 66, 44, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 53, 205, 44, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 125, 199, 44, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1))
if __name__ == "__main__": unittest.main()
