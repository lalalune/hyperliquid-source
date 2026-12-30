import struct, sys, unittest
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

def fixup(table, src, dest_bits):
    exponent = src >> 23 & 0xFF; fraction = src & 0x7FFFFF
    if exponent == 0xFF and fraction:
        index, high = 0, not fraction & 0x400000
    elif not src & 0x7FFFFFFF or src == 0x3F800000:
        index, high = 1, src == 0x3F800000
    elif exponent == 0xFF:
        index, high = 2, not src & 0x80000000
    else:
        index, high = 3, not src & 0x80000000
    table_byte = table >> (8 * index) & 0xFF
    code = table_byte >> 4 if high else table_byte & 15
    return (dest_bits, src, src | 0x7FC00000, 0xFFC00000,
            0xFF800000, 0x7F800000, (src & 0x80000000) | 0x7F800000,
            0x80000000, 0, 0xBF800000, 0x3F800000, 0x3F000000,
            0x42B40000, 0x3FC90FDB, 0x7F7FFFFF, 0xFF7FFFFF)[code]

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFF & ((1 << 128) - 1)
OLD_LOW = OLD & 0xFFFFFFFF

def src_with(low):
    return (SRC & ~0xFFFFFFFF) | low

class MaskedMemDestAbove15Vfixupimmss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x55, 0x0A, 0x55, 0x48, 0x08, 0xAB], "vfixupimmss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 5 << 8 | 0xAB << 16, 8),
                    ([0x62, 0x23, 0x2D, 0x83, 0x55, 0x4C, 0x81, 0x10, 0x12], "vfixupimmss", 25, ("m", 1, 8, 4, 64, False), 4, 3 | 8 | 26 << 8 | 0x12 << 16, 9),
                    ([0x62, 0x63, 0x0D, 0x87, 0x55, 0x38, 0xFF], "vfixupimmss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 30 << 8 | 0xFF << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x0A, 0x55, 0x48, 0x02, 0x00], "vfixupimmss", 17, ("m", 0, None, 1, 8, False), 4, 2 | 5 << 8, 8),
                    ([0x62, 0x63, 0x0D, 0x07, 0x55, 0x38, 0x10], "vfixupimmss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 30 << 8 | 0x10 << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x8A, 0x55, 0x48, 0x08, 0x00], "vfixupimmss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x55, 0x0A, 0x55, 0x48, 0x08, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x57), (2, 0x51),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x54), (4, 0x56), (4, 0x27),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: OLD, 30: src_with(0x40200000)},
                                k={7: mask}, mem={0: (4, 0xC0000000)})
                    m.step(dec(mod, [0x62, 0x63, 0x0D, p2, 0x55, 0x38, 0x00]))
                    if mask & 1: low = fixup(0xC0000000, 0x40200000, OLD_LOW)
                    elif zero: low = 0
                    else: low = OLD_LOW
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x00000000, 0x80000000, 0x3F800000, 0xBF800000,
                        0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001,
                        0xFFC12345, 0xFF800001, 0x00000001, 0x007FFFFF,
                        0x807FFFFF, 0x40200000, 0xC0200000, 0x3FC00000,
                        0xBFC00000, 0x7F7FFFFF, 0xFF7FFFFF, 0x00800000]
                tables = [c * 0x11111111 for c in range(16)] + [0x64532110, 0xFEDCBA98]
                for src in vals:
                    for table in tables:
                        for imm in (0x00, 0xFF):
                            m = machine(mod, zmm={31: OLD, 30: src_with(src)},
                                        k={7: 1}, mem={0: (4, table)})
                            m.step(dec(mod, [0x62, 0x63, 0x0D, 0x07, 0x55, 0x38, imm]))
                            self.assertEqual(m.zmm[31],
                                             fixup(table, src, OLD_LOW) | UPPER,
                                             (hex(table), hex(src), imm))
                m = machine(mod, zmm={17: OLD, 5: src_with(0xFF800000)},
                            k={2: 1}, mem={32: (4, 0x64532110)})
                m.step(dec(mod, [0x62, 0xE3, 0x55, 0x0A, 0x55, 0x48, 0x08, 0x10]))
                self.assertEqual(m.zmm[17], fixup(0x64532110, 0xFF800000, OLD_LOW) | UPPER)
if __name__ == "__main__":
    unittest.main()
