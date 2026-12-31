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

SRC = [fbits(1.5), fbits(2.5), fbits(-1.5), fbits(0.4),
       fbits(-0.6), fbits(3.0), 0x00000000, 0x80000000]
SRC2 = [0x7F800000, 0xFF800000, 0x7F800001, fbits(8388608.0),
        fbits(100.25), fbits(-100.75), fbits(0.5), fbits(-2.5)]
OLD = [0x3F000000 + 0x00010101 * i for i in range(8)]

def reduce_lane(bits, mode):
    sign, exp, frac = bits >> 31, (bits >> 23) & 0xFF, bits & 0x7FFFFF
    if exp == 0xFF and frac: return bits | 0x00400000
    if exp == 0xFF: return 0xFFC00000
    if exp == 0 and frac == 0: return sign << 31
    val = struct.unpack("<f", struct.pack("<I", bits))[0]
    if abs(val) >= 8388608.0: return 0
    if mode == 1: rounded = math.floor(val)
    elif mode == 2: rounded = math.ceil(val)
    elif mode == 3: rounded = math.trunc(val)
    else: rounded = round(val)
    return fbits(val - rounded)

def model(src, old, mask, z, mode):
    return pack([reduce_lane(src[i], mode) if mask >> i & 1
                 else (0 if z else old[i]) for i in range(8)])

class MaskedReg256DestAbove15Vreduceps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x7D, 0x2A, 0x56, 0xCC, 0x00], 17, ("x", 4), 2, 7), ([0x62, 0x03, 0x7D, 0xAF, 0x56, 0xFE, 0x03], 31, ("x", 30), 7 | 1 << 3 | 3 << 4, 7), ([0x62, 0xA3, 0x7D, 0x29, 0x56, 0xC0, 0x01], 16, ("x", 16), 1 | 1 << 4, 7), ([0x62, 0x23, 0x7D, 0x2B, 0x56, 0xC0, 0x02], 24, ("x", 16), 3 | 2 << 4, 7), ([0x62, 0xE3, 0x7D, 0xAA, 0x56, 0xCC, 0x00], 17, ("x", 4), 2 | 1 << 3, 7), ([0x62, 0x83, 0x7D, 0x2A, 0x56, 0xCF, 0x00], 17, ("x", 31), 2, 7), ([0x62, 0x43, 0x7D, 0xAD, 0x56, 0xC9, 0x01], 25, ("x", 9), 5 | 1 << 3 | 1 << 4, 7), ([0x62, 0xA3, 0x7D, 0x2E, 0x56, 0xE1, 0x02], 20, ("x", 17), 6 | 2 << 4, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x56, 0xC2, 0x03], 16, ("x", 2), 1 | 3 << 4, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vreduceps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x7D, 0x2A, 0x56, 0xCC, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE1), (1, 0xE2), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x79), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x55), (4, 0x57), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2):
                    for mode in range(4):
                        for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x56, 0xCC, mode]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 0, mode), (mode, hex(mask)))
                            self.assertEqual(m.xmm[17], model(src, OLD, mask, 0, mode) & ((1 << 128) - 1), (mode, hex(mask)))
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0x7D, 0xAA, 0x56, 0xCC, mode]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 1, mode), (mode, hex(mask)))
                # spot values: nearest even 1.5->-0.5, 2.5->0.5, -1.5->0.5
                m = machine(mod, k={2: 0xFF}, ymm={17: pack(OLD), 4: pack(SRC)})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x56, 0xCC, 0x00]))
                lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
                self.assertEqual(lanes[0], fbits(-0.5))
                self.assertEqual(lanes[1], fbits(0.5))
                self.assertEqual(lanes[2], fbits(0.5))
                self.assertEqual(lanes[5], 0)
                self.assertEqual(lanes[6], 0)
                self.assertEqual(lanes[7], 0x80000000)
                # trunc: 0.4->0.4, -0.6->-0.6
                m = machine(mod, k={2: 0xFF}, ymm={17: pack(OLD), 4: pack(SRC)})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x56, 0xCC, 0x03]))
                lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
                self.assertEqual(lanes[3], fbits(0.4))
                self.assertEqual(lanes[4], fbits(-0.6))
                # destination aliasing src: src read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x2A, 0x56, 0xC9, 0x01]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAA, 0, 1))
                m = machine(mod, k={5: 0x81}, ymm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0x7D, 0xAD, 0x56, 0xC9, 0x02]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x81, 1, 2))
if __name__ == "__main__": unittest.main()
