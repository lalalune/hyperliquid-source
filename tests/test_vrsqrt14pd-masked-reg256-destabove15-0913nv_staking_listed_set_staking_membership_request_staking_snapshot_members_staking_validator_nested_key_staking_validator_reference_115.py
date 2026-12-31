import math, struct, sys, unittest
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

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC = [dbits(1.0), dbits(-2.0), 0x0000000000000000, 0x8000000000000000]
SRC2 = [0x7FF0000000000000, 0xFFF0000000000000, 0x7FF4000000000000, 0x0000000000000001]
OLD = [0x3FE0000000000000 + 0x0001010101010101 * i for i in range(4)]

def rcp_lane(bits):
    sign, exp, frac = bits >> 63, (bits >> 52) & 0x7FF, bits & 0xFFFFFFFFFFFFF
    if exp == 0x7FF and frac: return bits | (1 << 51)
    if exp == 0x7FF: return 0 if not sign else 0xFFF8000000000000
    if exp == 0 and frac == 0: return (sign << 63) | 0x7FF0000000000000
    if sign: return 0xFFF8000000000000
    val = struct.unpack("<d", struct.pack("<Q", bits))[0]
    return dbits(1.0 / math.sqrt(val))

def model(src, old, mask, z):
    return pack([rcp_lane(src[i]) if mask >> i & 1
                 else (0 if z else old[i]) for i in range(4)])

class MaskedReg256DestAbove15Vrsqrt14pd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xFD, 0x29, 0x4E, 0xC2], 16, ("x", 2), 1, 6), ([0x62, 0x02, 0xFD, 0xAF, 0x4E, 0xFE], 31, ("x", 30), 7 | 1 << 3, 6), ([0x62, 0xA2, 0xFD, 0x29, 0x4E, 0xC0], 16, ("x", 16), 1, 6), ([0x62, 0xE2, 0xFD, 0x2A, 0x4E, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE2, 0xFD, 0xAA, 0x4E, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x82, 0xFD, 0x2A, 0x4E, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0xFD, 0x2B, 0x4E, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0xFD, 0xAD, 0x4E, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA2, 0xFD, 0x2E, 0x4E, 0xE1], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrsqrt14pd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x2A, 0x4E, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xF9), (2, 0xED), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x4C), (4, 0x4D), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2):
                    for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x3, 0xC]:
                        m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                        m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x4E, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 0), hex(mask))
                        self.assertEqual(m.xmm[17], model(src, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                        m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                        m.step(dec(mod, [0x62, 0xE2, 0xFD, 0xAA, 0x4E, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 4: pack(SRC)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x4E, 0xCC]))
                lanes = [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)]
                self.assertEqual(lanes[0], dbits(1.0))
                self.assertEqual(lanes[1], 0xFFF8000000000000)
                self.assertEqual(lanes[2], 0x7FF0000000000000)
                self.assertEqual(lanes[3], 0xFFF0000000000000)
                m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x4E, 0xCC]))
                lanes = [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)]
                self.assertEqual(lanes[0], 0)
                self.assertEqual(lanes[1], 0xFFF8000000000000)
                self.assertEqual(lanes[2], 0x7FF4000000000000 | (1 << 51))
                # destination aliasing src: src read before write
                m = machine(mod, k={2: 0xA}, ymm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0xFD, 0x2A, 0x4E, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xA, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0xFD, 0xAD, 0x4E, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
