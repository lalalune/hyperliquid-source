import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def dval(b): return struct.unpack("<d", struct.pack("<Q", b))[0]

def scalef(a_bits, b_bits):
    a, b = dval(a_bits), dval(b_bits)
    if math.isnan(a): return a_bits | (1 << 51)
    if math.isnan(b): return b_bits | (1 << 51)
    if math.isinf(a):
        return 0xFFF8000000000000 if (math.isinf(b) and b < 0) else a_bits
    if a == 0.0:
        return 0xFFF8000000000000 if (math.isinf(b) and b > 0) else a_bits
    if math.isinf(b):
        return (a_bits & (1 << 63)) if b < 0 else (a_bits & (1 << 63)) | 0x7FF0000000000000
    n = math.floor(b)
    if n > 3000: return (a_bits & (1 << 63)) | 0x7FF0000000000000
    if n < -3000: return a_bits & (1 << 63)
    try: return dbits(math.ldexp(a, n))
    except OverflowError: return (a_bits & (1 << 63)) | 0x7FF0000000000000

SRC1 = [dbits(1.5), dbits(-3.0), dbits(2.5), dbits(-0.75)]
SRC2 = [dbits(2.9), dbits(-1.9), dbits(0.5), dbits(-0.9)]
OLD = [0xA0A0A0A0A0A0A0A0, 0xB1B1B1B1B1B1B1B1, 0xC2C2C2C2C2C2C2C2, 0xD3D3D3D3D3D3D3D3]
def model(s1, s2, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(scalef(s1[i], s2[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return packq(out)

class MaskedReg256DestAbove15Vscalefpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x2C, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x2C, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x2C, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x2C, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x2C, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x2C, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x2C, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ([0x62, 0xA2, 0xFD, 0x22, 0x2C, 0xCA], 17, ("x", 18), 16 | 2 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vscalefpd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x2B), (4, 0x2D), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x3, 0xC, 0x6, 0xFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x2C, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(SRC1), 4: packq(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]))
                self.assertEqual([dval((m.zmm[17] >> (64*i)) & ((1<<64)-1)) for i in range(4)], [6.0, -0.75, 2.5, -0.375])
                s1 = [dbits(1.0), dbits(1.0), dbits(2.0), dbits(-1.0)]
                s2 = [dbits(-0.5), dbits(-1.5), dbits(-0.5), dbits(-1.5)]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(s2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]))
                self.assertEqual([dval((m.zmm[17] >> (64*i)) & ((1<<64)-1)) for i in range(4)], [0.5, 0.25, 1.0, -0.25])
                s1 = [dbits(float("inf")), dbits(0.0), dbits(1.0), 0x7FF4000000000001]
                s2 = [dbits(float("-inf")), dbits(float("inf")), dbits(float("inf")), dbits(1.0)]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(s2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]))
                self.assertEqual(m.zmm[17], packq([0xFFF8000000000000, 0xFFF8000000000000, dbits(float("inf")), 0x7FFC000000000001]))
                s1 = [dbits(float("-inf")), dbits(-0.0), dbits(-2.0), dbits(1.0)]
                s2 = [dbits(3.0), dbits(float("-inf")), dbits(float("-inf")), 0xFFF4000000000002]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(s2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]))
                self.assertEqual(m.zmm[17], packq([dbits(float("-inf")), dbits(-0.0), dbits(-0.0), 0xFFFC000000000002]))
                s1 = [dbits(1.0), dbits(-1.0), 3, dbits(-1.0)]
                s2 = [dbits(2000.0), dbits(-2000.0), dbits(-1.0), dbits(1e300)]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(s2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x2C, 0xCC]))
                self.assertEqual(m.zmm[17], packq([dbits(float("inf")), dbits(-0.0), 2, dbits(float("-inf"))]))
                m = machine(mod, k={2: 0xA}, ymm={17: packq(SRC1), 4: packq(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x2C, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xA, 0))
                m = machine(mod, k={2: 0x5}, ymm={17: packq(SRC2), 3: packq(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x2C, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x5, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 8: packq(SRC1), 9: packq(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x2C, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
