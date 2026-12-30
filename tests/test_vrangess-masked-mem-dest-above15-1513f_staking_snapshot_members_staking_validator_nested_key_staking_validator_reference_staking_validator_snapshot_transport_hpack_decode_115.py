import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

def range32(a_bits, b_bits, imm):
    def is_nan(x):
        return x >> 23 & 0xFF == 0xFF and x & 0x7FFFFF
    def is_snan(x):
        return is_nan(x) and not x & 0x400000
    if is_snan(a_bits):
        return a_bits | 0x400000
    if is_snan(b_bits):
        return b_bits | 0x400000
    if is_nan(a_bits) and is_nan(b_bits):
        sel = a_bits
    elif is_nan(a_bits):
        sel = b_bits
    elif is_nan(b_bits):
        sel = a_bits
    else:
        def key(x):
            return x ^ (0xFFFFFFFF if x >> 31 else 0x80000000)
        op_sel = imm & 3
        if op_sel == 0:
            sel = a_bits if key(a_bits) <= key(b_bits) else b_bits
        elif op_sel == 1:
            sel = a_bits if key(a_bits) >= key(b_bits) else b_bits
        elif op_sel == 2:
            if (a_bits & 0x7FFFFFFF) != (b_bits & 0x7FFFFFFF):
                sel = a_bits if (a_bits & 0x7FFFFFFF) < (b_bits & 0x7FFFFFFF) else b_bits
            else:
                sel = a_bits if key(a_bits) <= key(b_bits) else b_bits
        else:
            if (a_bits & 0x7FFFFFFF) != (b_bits & 0x7FFFFFFF):
                sel = a_bits if (a_bits & 0x7FFFFFFF) > (b_bits & 0x7FFFFFFF) else b_bits
            else:
                sel = a_bits if key(a_bits) >= key(b_bits) else b_bits
    mode = imm >> 2 & 3
    if mode == 0:
        sign = a_bits >> 31
    elif mode == 1:
        sign = sel >> 31
    elif mode == 2:
        sign = 0
    else:
        sign = 1
    return sign << 31 | sel & 0x7FFFFFFF

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFF & ((1 << 128) - 1)

class MaskedMemDestAbove15Vrangess(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x55, 0x0A, 0x51, 0x48, 0x08, 0x00], "vrangess", 17, ("m", 0, None, 1, 32, False), 4, 2 | 5 << 8, 8),
                    ([0x62, 0x23, 0x2D, 0x83, 0x51, 0x4C, 0x81, 0x10, 0x05], "vrangess", 25, ("m", 1, 8, 4, 64, False), 4, 3 | 8 | 26 << 8 | 5 << 16, 9),
                    ([0x62, 0x63, 0x0D, 0x87, 0x51, 0x38, 0x0F], "vrangess", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 30 << 8 | 15 << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x0A, 0x51, 0x48, 0x02, 0xA5], "vrangess", 17, ("m", 0, None, 1, 8, False), 4, 2 | 5 << 8 | 0xA5 << 16, 8),
                    ([0x62, 0x63, 0x0D, 0x07, 0x51, 0x38, 0x0A], "vrangess", 31, ("m", 0, None, 1, 0, False), 4, 7 | 30 << 8 | 10 << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x8A, 0x51, 0x48, 0x08, 0x00], "vrangess", 17, ("m", 0, None, 1, 32, False), 4, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x55, 0x0A, 0x51, 0x48, 0x08, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x57), (2, 0x51),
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
                    m = machine(mod, zmm={31: OLD, 30: UPPER | 0x40000000},
                                k={7: mask}, mem={0: (4, 0xC0400000)})
                    m.step(dec(mod, [0x62, 0x63, 0x0D, p2, 0x51, 0x38, 0x00]))
                    if mask & 1: low = range32(0x40000000, 0xC0400000, 0)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFF
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                pairs = [(0x40000000, 0x40400000), (0xC0000000, 0x40400000),
                         (0x40000000, 0xC0400000), (0xC0000000, 0xC0400000),
                         (0x40400000, 0x40000000), (0x00000000, 0x80000000),
                         (0x80000000, 0x00000000), (0x80000000, 0x80000000),
                         (0x40000000, 0xC0000000), (0xC0000000, 0x40000000),
                         (0x7FC00001, 0x40000000), (0x40000000, 0x7FC00002),
                         (0x7F800001, 0x40000000), (0x40000000, 0xFF800003),
                         (0xFFC12345, 0xFFC54321), (0x7FC00001, 0xFFC00002),
                         (0x7F800001, 0xFFC00002), (0xFFC00002, 0x7F800001),
                         (0x7F800001, 0xFF800002), (0xFF800002, 0x7F800001),
                         (0x7F800000, 0xFF800000), (0xFF800000, 0x7F800000),
                         (0x00000001, 0x80000002), (0x80000001, 0x00000002),
                         (0x7FC00001, 0x7F800000), (0x00800000, 0x807FFFFF)]
                for a_bits, b_bits in pairs:
                    for imm in list(range(16)) + [0xF0, 0xA5, 0x5A, 0xFF]:
                        m = machine(mod, zmm={31: OLD, 30: UPPER | a_bits},
                                    k={7: 1}, mem={0: (4, b_bits)})
                        m.step(dec(mod, [0x62, 0x63, 0x0D, 0x07, 0x51, 0x38, imm]))
                        self.assertEqual(m.zmm[31], range32(a_bits, b_bits, imm) | UPPER,
                                         (hex(a_bits), hex(b_bits), imm))
                m = machine(mod, zmm={17: OLD, 5: UPPER | 0xC0200000},
                            k={2: 1}, mem={32: (4, 0x40200000)})
                m.step(dec(mod, [0x62, 0xE3, 0x55, 0x0A, 0x51, 0x48, 0x08, 0x0B]))
                self.assertEqual(m.zmm[17], range32(0xC0200000, 0x40200000, 0x0B) | UPPER)
if __name__ == "__main__":
    unittest.main()
