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

def getexp(bits):
    exp = bits >> 23 & 0xFF; mant = bits & 0x7FFFFF
    if exp == 0xFF and mant:
        return bits | 0x400000
    if exp == 0xFF:
        return 0x7F800000
    if not (exp or mant):
        return 0xFF800000
    if exp:
        e = exp - 127
    else:
        sig = mant; e = -126
        while not sig & 0x800000:
            sig <<= 1; e -= 1
    return struct.unpack("<I", struct.pack("<f", float(e)))[0]

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFF & ((1 << 128) - 1)

class MaskedMemDestAbove15Vgetexpss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x0A, 0x43, 0x48, 0x08], "vgetexpss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x83, 0x43, 0x4C, 0x81, 0x10], "vgetexpss", 25, ("m", 1, 8, 4, 64, False), 4, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0x43, 0x38], "vgetexpss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x8A, 0x43, 0x48, 0x08], "vgetexpss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 8 | 5 << 8, 7),
                    ([0x62, 0x62, 0x0D, 0x07, 0x43, 0x38], "vgetexpss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 30 << 8, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x55, 0x0A, 0x43, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x57), (2, 0x51),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x42), (4, 0x44), (4, 0x5A),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True), (1, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: mask}, mem={0: (4, 0x40400000)})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, p2, 0x43, 0x38]))
                    if mask & 1: low = getexp(0x40400000)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFF
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x3FC00000, 0xBFC00000, 0x40400000, 0x80000000,
                        0x00000000, 0x7F800000, 0xFF800000, 0x7FC00001,
                        0x7F800001, 0xFFC12345, 0x00000001, 0x007FFFFF,
                        0x807FFFFF, 0x00800000, 0x7F7FFFFF, 0x3F800000,
                        0xBF800000, 0x00010000, 0x00400000, 0x7EFFFFFF,
                        0x01000000, 0x358637BD, 0x3F000000, 0x40000000]
                for mem32 in vals:
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: 1}, mem={0: (4, mem32)})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x07, 0x43, 0x38]))
                    self.assertEqual(m.zmm[31], getexp(mem32) | UPPER, hex(mem32))
                m = machine(mod, zmm={17: OLD, 5: SRC},
                            k={2: 1}, mem={32: (4, 0x00000001)})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x0A, 0x43, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], getexp(0x00000001) | UPPER)
if __name__ == "__main__":
    unittest.main()
