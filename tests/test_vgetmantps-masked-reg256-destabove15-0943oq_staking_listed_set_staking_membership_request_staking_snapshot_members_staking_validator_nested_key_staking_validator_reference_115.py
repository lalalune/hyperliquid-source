import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [fbits(1.0), fbits(1.5), fbits(2.0), fbits(3.0),
       fbits(0.5), fbits(0.75), fbits(-1.5), fbits(-6.0)]
SRC2 = [0x00000000, 0x80000000, 0x7F800000, 0xFF800000,
        0x7FC00000, 0xFFC12345, 0x7F800001, 0x007FFFFF]
SRC3 = [0x00000001, 0x00400000, 0x00800000, 0x3FBFFFFF,
        0x3FC00001, 0x80000001, 0xFF800001, 0x7F7FFFFF]
OLD = [0x3F000000 + 0x00010101 * i for i in range(8)]

def getmant_lane(bits, imm):
    sign, exp, frac = bits >> 31, (bits >> 23) & 0xFF, bits & 0x7FFFFF
    interv, sign_ctrl = imm & 3, imm >> 2 & 3
    if exp == 0xFF and frac: return bits | 0x00400000
    if sign_ctrl >= 2 and sign and (exp or frac): return 0xFFC00000
    out_sign = sign if sign_ctrl in (0, 2) else 0
    if exp == 0xFF or (exp == 0 and frac == 0):
        return (out_sign << 31) | 0x3F800000
    if exp:
        nfrac, unbiased = frac, exp - 127
    else:
        bl = frac.bit_length()
        nfrac = (frac << (24 - bl)) & 0x7FFFFF
        unbiased = bl - 1 - 149
    if interv == 0: k = 0
    elif interv == 1: k = -1 if unbiased % 2 else 0
    elif interv == 2: k = -1
    else: k = -1 if nfrac >= 0x400000 else 0
    return (out_sign << 31) | ((127 + k) << 23) | nfrac

def model(src, old, mask, z, imm):
    return pack([getmant_lane(src[i], imm) if mask >> i & 1
                 else (0 if z else old[i]) for i in range(8)])

class MaskedReg256DestAbove15Vgetmantps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x7D, 0x2A, 0x26, 0xCC, 0x1B], 17, ("x", 4), 2 | 0x1B << 4, 7), ([0x62, 0xA3, 0x7D, 0xAA, 0x26, 0xCC, 0xE4], 17, ("x", 20), 2 | 1 << 3 | 0xE4 << 4, 7), ([0x62, 0x23, 0x7D, 0xAF, 0x26, 0xFB, 0x00], 31, ("x", 19), 7 | 1 << 3, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x26, 0xC0, 0xFF], 16, ("x", 0), 1 | 0xFF << 4, 7), ([0x62, 0xA3, 0x7D, 0x2A, 0x26, 0xC9, 0x05], 17, ("x", 17), 2 | 0x05 << 4, 7), ([0x62, 0x83, 0x7D, 0x2A, 0x26, 0xCF, 0x0A], 17, ("x", 31), 2 | 0x0A << 4, 7), ([0x62, 0x23, 0x7D, 0x2B, 0x26, 0xC0, 0x03], 24, ("x", 16), 3 | 0x03 << 4, 7), ([0x62, 0x43, 0x7D, 0xAD, 0x26, 0xC9, 0x0C], 25, ("x", 9), 5 | 1 << 3 | 0x0C << 4, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vgetmantps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x7D, 0x2A, 0x26, 0xCC, 0x1B]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x6D), (2, 0x5D), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x00), (4, 0x02), (4, 0x25), (4, 0x27), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2, SRC3):
                    for imm in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x1B, 0xE4, 0xF5, 0xFF]:
                        for mask in [0, 0xFF, 0xAA, 0x55, 0x81]:
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x26, 0xCC, imm]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                            self.assertEqual(m.xmm[17], model(src, OLD, mask, 0, imm) & ((1 << 128) - 1))
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0x7D, 0xAA, 0x26, 0xCC, imm]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                # explicit Intel interval/sign anchors
                anchors = [(fbits(1.5), 3, fbits(0.75)), (fbits(1.25), 3, fbits(1.25)),
                           (fbits(2.0), 1, fbits(0.5)), (fbits(4.0), 1, fbits(1.0)),
                           (fbits(0.5), 1, fbits(0.5)), (fbits(1.5), 2, fbits(0.75)),
                           (fbits(-1.5), 0, fbits(-1.5)), (fbits(-1.5), 4, fbits(1.5)),
                           (fbits(-1.5), 8, 0xFFC00000), (0x80000000, 8, 0xBF800000),
                           (0x80000000, 12, 0x3F800000), (0x00000000, 2, 0x3F800000),
                           (0x7F800000, 2, 0x3F800000), (0xFF800000, 8, 0xFFC00000),
                           (0x7F800001, 15, 0x7FC00001), (0x007FFFFF, 0, 0x3FFFFFfe),
                           (0x00400000, 1, 0x3F000000)]
                for bits, imm, want in anchors:
                    m = machine(mod, k={2: 0x01}, ymm={17: pack(OLD), 4: bits})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x26, 0xCC, imm]))
                    self.assertEqual(m.zmm[17] & 0xFFFFFFFF, want, (hex(bits), hex(imm)))
                # destination aliasing source: source/old read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x2A, 0x26, 0xC9, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAA, 0, 0x05))
                m = machine(mod, k={5: 0x81}, ymm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0x7D, 0xAD, 0x26, 0xC9, 0x0C]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x81, 1, 0x0C))
if __name__ == "__main__": unittest.main()
