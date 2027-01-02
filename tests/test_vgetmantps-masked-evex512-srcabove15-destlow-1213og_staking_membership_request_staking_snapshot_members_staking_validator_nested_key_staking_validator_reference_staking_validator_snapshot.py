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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC = [0x3FC00000, 0x3FA00000, 0x40000000, 0x40800000, 0x3F000000, 0x3F800000, 0xBFC00000, 0xC0E00000, 0x3F400000, 0x40900000, 0xBE800000, 0x41400000, 0x00000000, 0x80000000, 0x7F800000, 0xFF800000]
SRCB = [0x7FC00001, 0xFFA00001, 0x7F800001, 0x007FFFFF, 0x00000001, 0x00400000, 0x00800000, 0x3FBFFFFF, 0x3FC00001, 0x80000001, 0xFF800001, 0x7F7FFFFF, 0xC0200000, 0x3E800000, 0x43000000, 0xC3000000]
OLD = [0x3F000000 + i * 0x010101 for i in range(16)]
def getmant_lane(bits, imm):
    sign, exp, frac = bits >> 31, (bits >> 23) & 0xFF, bits & 0x7FFFFF
    interv, sc = imm & 3, imm >> 2 & 3
    if exp == 0xFF and frac: return bits | 0x00400000
    if sc >= 2 and sign and (exp or frac): return 0xFFC00000
    out_sign = sign if sc in (0, 2) else 0
    if exp == 0xFF or (exp == 0 and frac == 0): return (out_sign << 31) | 0x3F800000
    if exp: nfrac, unbiased = frac, exp - 127
    else:
        bl = frac.bit_length()
        nfrac = (frac << (24 - bl)) & 0x7FFFFF
        unbiased = bl - 1 - 149
    k = 0 if interv == 0 else (-1 if unbiased % 2 else 0) if interv == 1 else -1 if interv == 2 else (-1 if nfrac >= 0x400000 else 0)
    return (out_sign << 31) | ((127 + k) << 23) | nfrac
def model(src, old, mask, z, imm):
    return pack([getmant_lane(src[l], imm) if mask >> l & 1 else 0 if z else old[l] for l in range(16)])
ALL = (1 << 16) - 1
class MaskedEvex512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 179, 125, 74, 38, 209, 0], 2, ('x', 17), 2), ([98, 179, 125, 202, 38, 209, 15], 2, ('x', 17), 250), ([98, 19, 125, 207, 38, 255, 7], 15, ('x', 31), 127), ([98, 179, 125, 73, 38, 192, 10], 0, ('x', 16), 161), ([98, 51, 125, 75, 38, 204, 5], 9, ('x', 20), 83), ([98, 19, 125, 205, 38, 197, 3], 8, ('x', 29), 61), ([98, 179, 125, 78, 38, 251, 12], 7, ('x', 19), 198), ([98, 179, 125, 76, 38, 221, 9], 3, ('x', 21), 148), ([98, 51, 125, 74, 38, 230, 6], 12, ('x', 22), 98), ([98, 179, 125, 73, 38, 201, 1], 1, ('x', 17), 17), ([98, 147, 125, 73, 38, 232, 14], 5, ('x', 24), 225), ([98, 51, 125, 79, 38, 208, 11], 10, ('x', 16), 183)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetmantps", ("x", a), b, 64, cc, 7))
                base = [98, 179, 125, 74, 38, 209, 0]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 178), (1, 177), (2, 253), (2, 121), (2, 124), (2, 126), (2, 61), (3, 72), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (4, 37), (4, 39), (4, 0), (5, 81), (5, 145), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(16):
                    raw = [98, 179, 125, 74, 38, 209, imm]
                    for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                    rawz = [98, 179, 125, 202, 38, 209, imm]
                    m = machine(mod, k={2: 0x3C3C}, zmm={2: pack(OLD), 17: pack(SRCB)})
                    m.step(dec(mod, rawz))
                    self.assertEqual(m.zmm[2], model(SRCB, OLD, 0x3C3C, 1, imm), imm)
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 31: pack(SRCB)})
                m.step(dec(mod, [98, 19, 125, 207, 38, 255, 7])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1, 7))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 73, 38, 192, 10])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0, 10))
    def test_anchors(self):
        def fb(x): return struct.unpack("<I", struct.pack("<f", x))[0]
        anchors = [(fb(1.5), 3, fb(0.75)), (fb(1.25), 3, fb(1.25)), (fb(2.0), 1, fb(0.5)), (fb(4.0), 1, fb(1.0)), (fb(0.5), 1, fb(0.5)), (fb(1.5), 2, fb(0.75)), (fb(-1.5), 0, fb(-1.5)), (fb(-1.5), 4, fb(1.5)), (fb(-1.5), 8, 0xFFC00000), (0x80000000, 8, 0xBF800000), (0x80000000, 12, 0x3F800000), (0x00000000, 2, 0x3F800000), (0x7F800000, 2, 0x3F800000), (0xFF800000, 8, 0xFFC00000), (0xFF800000, 4, 0x3F800000), (0x7F800001, 15, 0x7FC00001), (0x007FFFFF, 0, 0x3FFFFF7F if False else 0x3FFFFFfe), (0x00400000, 1, 0x3F000000), (fb(-1.5), 0xF4, fb(1.5)), (fb(3.0), 0xE1, fb(0.75))]
        for mod in MODULES:
            for bits, imm, want in anchors:
                m = machine(mod, k={2: 1}, zmm={2: pack(OLD), 17: bits})
                m.step(dec(mod, [98, 179, 125, 74, 38, 209, imm]))
                self.assertEqual(m.zmm[2] & 0xFFFFFFFF, want, (hex(bits), hex(imm)))
if __name__ == "__main__": unittest.main()
