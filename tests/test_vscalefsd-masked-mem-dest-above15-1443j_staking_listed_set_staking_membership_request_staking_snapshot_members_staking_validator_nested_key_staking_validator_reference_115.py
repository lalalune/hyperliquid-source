import math, struct, sys, unittest
from fractions import Fraction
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

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def f64bits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
DUPPER = 0xD000000000000001 << 64
SUPPER = 0x5000000000000001 << 64
def scale_model(sbits, mbits):
    sign = sbits >> 63
    sexp = sbits >> 52 & 0x7FF; sfrac = sbits & (1 << 52) - 1
    mexp = mbits >> 52 & 0x7FF; mfrac = mbits & (1 << 52) - 1
    if sexp == 0x7FF and sfrac: return sbits | 1 << 51
    if mexp == 0x7FF and mfrac: return mbits | 1 << 51
    if mexp == 0x7FF:
        if not mbits >> 63:
            return 0xFFF8000000000000 if sexp == 0 and not sfrac else sign << 63 | 0x7FF0000000000000
        return 0xFFF8000000000000 if sexp == 0x7FF else sign << 63
    if sexp == 0x7FF or (sexp == 0 and not sfrac): return sbits
    n = math.floor(struct.unpack("<d", struct.pack("<Q", mbits))[0])
    if n > 2100: return sign << 63 | 0x7FF0000000000000
    if n < -2200: return sign << 63
    s = struct.unpack("<d", struct.pack("<Q", sbits))[0]
    try:
        f = float(Fraction(s) * Fraction(2) ** n)
    except OverflowError:
        return sign << 63 | 0x7FF0000000000000
    b = f64bits(f)
    return sign << 63 if b & 0x7FFFFFFFFFFFFFFF == 0 else b
def model(dbits, sbits, mbits, maskbit, zero):
    if maskbit:
        bits = scale_model(sbits, mbits)
    elif zero:
        bits = 0
    else:
        bits = dbits
    return SUPPER | bits

class MaskedMemDestAbove15Vscalefsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xD5, 0x0A, 0x2D, 0x48, 0x08], "vscalefsd", 17, ("m", 0, None, 1, 64, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0x83, 0x2D, 0x4C, 0x81, 0x08], "vscalefsd", 25, ("m", 1, 8, 4, 64, False), 16, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0x87, 0x2D, 0x38], "vscalefsd", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x0A, 0x2D, 0x48, 0x10], "vscalefsd", 17, ("m", 0, None, 1, 128, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x62, 0x8D, 0x07, 0x2D, 0x38], "vscalefsd", 31, ("m", 0, None, 1, 0, False), 16, 7 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x8A, 0x2D, 0x48, 0x08], "vscalefsd", 17, ("m", 0, None, 1, 64, False), 16, 2 | 8 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xD5, 0x0A, 0x2D, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7),
                                 (2, 0xD1), (3, 0x1A), (3, 0x08), (3, 0x2A),
                                 (3, 0x4A), (3, 0x6A), (4, 0x2C), (4, 0x2E),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0xF2] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for sbits, mbits in [(0x3FF8000000000000, 0x400E666666666666), (0x3FF8000000000000, 0xC00E666666666666),
                                     (0x3FF8000000000000, 0x8000000000000001), (0x3FF8000000000000, 0x0000000000000001),
                                     (0x3FF8000000000000, 0xBFF0000000000000), (0x0000000000000001, 0x4024000000000000),
                                     (0x000FFFFFFFFFFFFF, 0x3FF0000000000000), (0x7FEFFFFFFFFFFFFF, 0x3FF0000000000000),
                                     (0xFFEFFFFFFFFFFFFF, 0x3FF0000000000000), (0x3FF0000000000000, 0x40A0000000000000),
                                     (0x3FF0000000000000, 0xC0A0000000000000), (0x0010000000000000, 0xBFF0000000000000),
                                     (0x0010000000000001, 0xBFF0000000000000), (0x0010000000000003, 0xBFF0000000000000),
                                     (0x0000000000000001, 0xBFF0000000000000), (0x0000000000000003, 0xBFF0000000000000),
                                     (0x8000000000000001, 0xBFF0000000000000), (0x7FF8000000000001, 0x4000000000000000),
                                     (0x7FF0000000000001, 0x4000000000000000), (0x3FF8000000000000, 0x7FF8000000000001),
                                     (0x3FF8000000000000, 0x7FF0000000000001), (0xFFF0000000000001, 0x7FF0000000000002),
                                     (0x7FF0000000000000, 0x4000000000000000), (0xFFF0000000000000, 0xC000000000000000),
                                     (0x3FF8000000000000, 0x7FF0000000000000), (0xBFF8000000000000, 0x7FF0000000000000),
                                     (0x3FF8000000000000, 0xFFF0000000000000), (0xBFF8000000000000, 0xFFF0000000000000),
                                     (0x0000000000000000, 0x7FF0000000000000), (0x8000000000000000, 0x7FF0000000000000),
                                     (0x0000000000000000, 0xFFF0000000000000), (0x7FF0000000000000, 0xFFF0000000000000),
                                     (0xFFF0000000000000, 0xFFF0000000000000), (0x7FF0000000000000, 0x7FF0000000000000),
                                     (0x0000000000000000, 0x4000000000000000), (0x8000000000000000, 0xC000000000000000),
                                     (0x3FF8000000000000, 0x43E0000000000000), (0x3FF8000000000000, 0xC3E0000000000000)]:
                    for mask, z in [(1, 0), (0xFFFF, 1), (0, 0), (0xFFFE, 0), (0, 1)]:
                        m = machine(mod, zmm={17: DUPPER | f64bits(2.5) | (0xFF << 200),
                                              5: SUPPER | sbits},
                                    k={2: mask}, mem={64: (8, mbits)})
                        m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x0A | (z << 7), 0x2D, 0x48, 0x08]))
                        want = model(f64bits(2.5), sbits, mbits, mask & 1, bool(z))
                        self.assertEqual(m.zmm[17], want)
                        self.assertEqual(m.xmm[17], want)
                m = machine(mod, zmm={31: DUPPER | f64bits(2.5), 30: SUPPER | f64bits(1.5)},
                            k={7: 1}, mem={0: (8, f64bits(2.0))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0x87, 0x2D, 0x38]))
                self.assertEqual(m.zmm[31], model(f64bits(2.5), 0x3FF8000000000000, 0x4000000000000000, 1, True))
if __name__ == "__main__":
    unittest.main()
