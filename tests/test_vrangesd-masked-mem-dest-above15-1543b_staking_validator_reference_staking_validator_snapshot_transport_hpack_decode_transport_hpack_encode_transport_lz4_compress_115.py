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

def range64(a_bits, b_bits, imm):
    def is_nan(x):
        return x >> 52 & 0x7FF == 0x7FF and x & 0xFFFFFFFFFFFFF
    def is_snan(x):
        return is_nan(x) and not x & 0x8000000000000
    if is_snan(a_bits):
        return a_bits | 0x8000000000000
    if is_snan(b_bits):
        return b_bits | 0x8000000000000
    if is_nan(a_bits) and is_nan(b_bits):
        sel = a_bits
    elif is_nan(a_bits):
        sel = b_bits
    elif is_nan(b_bits):
        sel = a_bits
    else:
        def key(x):
            return x ^ (0xFFFFFFFFFFFFFFFF if x >> 63 else 0x8000000000000000)
        op_sel = imm & 3
        if op_sel == 0:
            sel = a_bits if key(a_bits) <= key(b_bits) else b_bits
        elif op_sel == 1:
            sel = a_bits if key(a_bits) >= key(b_bits) else b_bits
        elif op_sel == 2:
            if (a_bits & 0x7FFFFFFFFFFFFFFF) != (b_bits & 0x7FFFFFFFFFFFFFFF):
                sel = a_bits if (a_bits & 0x7FFFFFFFFFFFFFFF) < (b_bits & 0x7FFFFFFFFFFFFFFF) else b_bits
            else:
                sel = a_bits if key(a_bits) <= key(b_bits) else b_bits
        else:
            if (a_bits & 0x7FFFFFFFFFFFFFFF) != (b_bits & 0x7FFFFFFFFFFFFFFF):
                sel = a_bits if (a_bits & 0x7FFFFFFFFFFFFFFF) > (b_bits & 0x7FFFFFFFFFFFFFFF) else b_bits
            else:
                sel = a_bits if key(a_bits) >= key(b_bits) else b_bits
    mode = imm >> 2 & 3
    if mode == 0:
        sign = a_bits >> 63
    elif mode == 1:
        sign = sel >> 63
    elif mode == 2:
        sign = 0
    else:
        sign = 1
    return sign << 63 | sel & 0x7FFFFFFFFFFFFFFF

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3FF0000000000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFFFFFFFFFF & ((1 << 128) - 1)

class MaskedMemDestAbove15Vrangesd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x51, 0x48, 0x08, 0x00], "vrangesd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 5 << 8, 8),
                    ([0x62, 0x23, 0xAD, 0x83, 0x51, 0x4C, 0x81, 0x10, 0x05], "vrangesd", 25, ("m", 1, 8, 4, 128, False), 8, 3 | 8 | 26 << 8 | 5 << 16, 9),
                    ([0x62, 0x63, 0x8D, 0x87, 0x51, 0x38, 0x0F], "vrangesd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8 | 15 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x51, 0x48, 0x02, 0xA5], "vrangesd", 17, ("m", 0, None, 1, 16, False), 8, 2 | 5 << 8 | 0xA5 << 16, 8),
                    ([0x62, 0x63, 0x8D, 0x07, 0x51, 0x38, 0x0A], "vrangesd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8 | 10 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x8A, 0x51, 0x48, 0x08, 0x00], "vrangesd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xD5, 0x0A, 0x51, 0x48, 0x08, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x50), (4, 0x52), (4, 0x27),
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
                    m = machine(mod, zmm={31: OLD, 30: UPPER | 0x4000000000000000},
                                k={7: mask}, mem={0: (8, 0xC008000000000000)})
                    m.step(dec(mod, [0x62, 0x63, 0x8D, p2, 0x51, 0x38, 0x00]))
                    if mask & 1: low = range64(0x4000000000000000, 0xC008000000000000, 0)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFFFFFFFFFF
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                pairs = [(0x4000000000000000, 0x4008000000000000), (0xC000000000000000, 0x4008000000000000),
                         (0x4000000000000000, 0xC008000000000000), (0xC000000000000000, 0xC008000000000000),
                         (0x4008000000000000, 0x4000000000000000), (0x0000000000000000, 0x8000000000000000),
                         (0x8000000000000000, 0x0000000000000000), (0x8000000000000000, 0x8000000000000000),
                         (0x4000000000000000, 0xC000000000000000), (0xC000000000000000, 0x4000000000000000),
                         (0x7FF8000000000001, 0x4000000000000000), (0x4000000000000000, 0x7FF8000000000002),
                         (0x7FF0000000000001, 0x4000000000000000), (0x4000000000000000, 0xFFF0000000000003),
                         (0xFFF8123456789ABC, 0xFFF8543210987654), (0x7FF8000000000001, 0xFFF8000000000002),
                         (0x7FF0000000000001, 0xFFF8000000000002), (0xFFF8000000000002, 0x7FF0000000000001),
                         (0x7FF0000000000001, 0xFFF0000000000002), (0xFFF0000000000002, 0x7FF0000000000001),
                         (0x7FF0000000000000, 0xFFF0000000000000), (0xFFF0000000000000, 0x7FF0000000000000),
                         (0x0000000000000001, 0x8000000000000002), (0x8000000000000001, 0x0000000000000002),
                         (0x7FF8000000000001, 0x7FF0000000000000), (0x0010000000000000, 0x800FFFFFFFFFFFFF)]
                for a_bits, b_bits in pairs:
                    for imm in list(range(16)) + [0xF0, 0xA5, 0x5A, 0xFF]:
                        m = machine(mod, zmm={31: OLD, 30: UPPER | a_bits},
                                    k={7: 1}, mem={0: (8, b_bits)})
                        m.step(dec(mod, [0x62, 0x63, 0x8D, 0x07, 0x51, 0x38, imm]))
                        self.assertEqual(m.zmm[31], range64(a_bits, b_bits, imm) | UPPER,
                                         (hex(a_bits), hex(b_bits), imm))
                m = machine(mod, zmm={17: OLD, 5: UPPER | 0xC004000000000000},
                            k={2: 1}, mem={64: (8, 0x4004000000000000)})
                m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x0A, 0x51, 0x48, 0x08, 0x0B]))
                self.assertEqual(m.zmm[17], range64(0xC004000000000000, 0x4004000000000000, 0x0B) | UPPER)
if __name__ == "__main__":
    unittest.main()
