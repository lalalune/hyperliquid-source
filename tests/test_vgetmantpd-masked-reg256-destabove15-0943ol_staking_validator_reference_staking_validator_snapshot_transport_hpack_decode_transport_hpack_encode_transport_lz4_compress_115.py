import struct, sys, unittest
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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

# 6.0 (exp odd unbiased 2? 6=1.5*2^2 even), 3.0 (1.5*2^1 odd), 1.25, -6.0
SRC = [dbits(6.0), dbits(3.0), dbits(1.25), dbits(-6.0)]
SRC2 = [0x7FF0000000000000, 0xFFF0000000000000, 0x0000000000000000, 0x8000000000000000]
SRC3 = [0x7FF4000000000000, 0x0000000000000001, dbits(1.75), dbits(-0.75)]
OLD = [0x3FE0000000000000 + 0x0001010101010101 * i for i in range(4)]

def getmant_lane(bits, imm8):
    sc, interv = imm8 >> 2 & 3, imm8 & 3
    sign, exp, frac = bits >> 63, (bits >> 52) & 0x7FF, bits & 0xFFFFFFFFFFFFF
    dst_sign = 0 if sc & 1 else sign
    signed_one = 0x3FF0000000000000 if sc & 1 else 0xBFF0000000000000
    if exp == 0x7FF and frac: return bits | (1 << 51)
    if not sign and (exp == 0x7FF or (exp == 0 and frac == 0)):
        return 0x3FF0000000000000
    if sign and exp == 0 and frac == 0: return signed_one
    if sign and (exp == 0x7FF or sc & 2):
        return 0xFFF8000000000000 if sc & 2 else signed_one
    dst_exp, dst_frac = exp, frac
    if exp == 0 and frac:
        dst_exp = 1023; jbit = 0
        while not jbit:
            jbit = dst_frac >> 51 & 1
            dst_frac = (dst_frac << 1) & 0xFFFFFFFFFFFFF
            dst_exp -= 1
    if interv == 0: dst_exp = 1023
    elif interv == 1: dst_exp = 1022 if (dst_exp - 1023) & 1 else 1023
    elif interv == 2: dst_exp = 1022
    else: dst_exp = 1022 if dst_frac >> 51 & 1 else 1023
    return dst_sign << 63 | dst_exp << 52 | dst_frac

def model(src, old, mask, z, imm8):
    return pack([getmant_lane(src[i], imm8) if mask >> i & 1
                 else (0 if z else old[i]) for i in range(4)])

class MaskedReg256DestAbove15Vgetmantpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xFD, 0x29, 0x26, 0xC2, 0x00], 16, ("x", 2), 1, 7), ([0x62, 0x03, 0xFD, 0xAF, 0x26, 0xFE, 0x0F], 31, ("x", 30), 7 | 1 << 3 | 0x0F << 4, 7), ([0x62, 0xA3, 0xFD, 0x2A, 0x26, 0xCA, 0x05], 17, ("x", 18), 2 | 5 << 4, 7), ([0x62, 0xE3, 0xFD, 0xAA, 0x26, 0xCC, 0xF0], 17, ("x", 4), 2 | 1 << 3 | 0xF0 << 4, 7), ([0x62, 0x83, 0xFD, 0x2A, 0x26, 0xCF, 0x03], 17, ("x", 31), 2 | 3 << 4, 7), ([0x62, 0x23, 0xFD, 0x2B, 0x26, 0xC0, 0x09], 24, ("x", 16), 3 | 9 << 4, 7), ([0x62, 0x43, 0xFD, 0xAD, 0x26, 0xC9, 0x0C], 25, ("x", 9), 5 | 1 << 3 | 12 << 4, 7), ([0x62, 0xA3, 0xFD, 0x2E, 0x26, 0xE1, 0x06], 20, ("x", 17), 6 | 6 << 4, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vgetmantpd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x2A, 0x26, 0xCC, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xF9), (2, 0xED), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x27), (4, 0x25), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2, SRC3):
                    for imm8 in range(16):
                        for mask in [0xF, 0xA, 0x5]:
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x26, 0xCC, imm8]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 0, imm8), (hex(mask), imm8))
                            self.assertEqual(m.xmm[17], model(src, OLD, mask, 0, imm8) & ((1 << 128) - 1))
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0xFD, 0xAA, 0x26, 0xCC, imm8]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 1, imm8), (hex(mask), imm8))
                # explicit interval/sign checks: 6.0=1.5*2^2, 3.0=1.5*2^1, 1.25, -6.0
                def lanes(imm8, src=SRC):
                    m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x26, 0xCC, imm8]))
                    return [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)]
                self.assertEqual(lanes(0x00), [dbits(1.5), dbits(1.5), dbits(1.25), dbits(-1.5)])
                self.assertEqual(lanes(0x01), [dbits(1.5), dbits(0.75), dbits(1.25), dbits(-1.5)])
                self.assertEqual(lanes(0x02), [dbits(0.75), dbits(0.75), dbits(0.625), dbits(-0.75)])
                self.assertEqual(lanes(0x03), [dbits(0.75), dbits(0.75), dbits(1.25), dbits(-0.75)])
                self.assertEqual(lanes(0x04), [dbits(1.5), dbits(1.5), dbits(1.25), dbits(1.5)])
                self.assertEqual(lanes(0x08), [dbits(1.5), dbits(1.5), dbits(1.25), 0xFFF8000000000000])
                self.assertEqual(lanes(0x0C), [dbits(1.5), dbits(1.5), dbits(1.25), 0xFFF8000000000000])
                self.assertEqual(lanes(0x00, SRC2), [dbits(1.0), dbits(-1.0), dbits(1.0), dbits(-1.0)])
                self.assertEqual(lanes(0x04, SRC2), [dbits(1.0), dbits(1.0), dbits(1.0), dbits(1.0)])
                self.assertEqual(lanes(0x08, SRC2), [dbits(1.0), 0xFFF8000000000000, dbits(1.0), dbits(-1.0)])
                self.assertEqual(lanes(0x00, SRC3)[0], 0x7FF4000000000000 | (1 << 51))
                # destination aliasing src: src read before write
                m = machine(mod, k={2: 0xA}, ymm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x2A, 0x26, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xA, 0, 3))
                m = machine(mod, k={5: 0x9}, ymm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0xAD, 0x26, 0xC9, 0x0C]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x9, 1, 12))
if __name__ == "__main__": unittest.main()
