import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.memory = FakeMemory()
    m.unsupported_flags = set(["stale"])
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


PSRLW = [0x66, 0x0F, 0xD1, 0xD1]
PSRLD = [0x66, 0x0F, 0xD2, 0xD1]
PSRLQ = [0x66, 0x0F, 0xD3, 0xD1]
PSRAW = [0x66, 0x0F, 0xE1, 0xD1]
PSRAD = [0x66, 0x0F, 0xE2, 0xD1]
PSLLW = [0x66, 0x0F, 0xF1, 0xD1]
PSLLD = [0x66, 0x0F, 0xF2, 0xD1]
PSLLQ = [0x66, 0x0F, 0xF3, 0xD1]


class PshiftregTests(unittest.TestCase):
    def test_decode_all_eight(self):
        for raw, op in ((PSRLW, "psrlw_reg"), (PSRLD, "psrld_reg"), (PSRLQ, "psrlq_reg"),
                        (PSRAW, "psraw_reg"), (PSRAD, "psrad_reg"), (PSLLW, "psllw_reg"),
                        (PSLLD, "pslld_reg"), (PSLLQ, "psllq_reg")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xD1, 0xC1])

    def test_psllw_shifts_every_word_by_the_xmm_count(self):
        m = run(x86_115, PSLLW, {1: 3, 2: pack([1, 2], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([8, 16], 2))

    def test_psrad_is_an_arithmetic_dword_shift(self):
        m = run(x86_115, PSRAD, {1: 1, 2: pack([0x80000000, 4], 4)})
        self.assertEqual(m.xmm[2], pack([0xC0000000, 2], 4))

    def test_psrad_with_a_large_count_fills_the_sign(self):
        m = run(x86_115, PSRAD, {1: 40, 2: pack([0x80000000, 4], 4)})
        self.assertEqual(m.xmm[2], pack([0xFFFFFFFF, 0], 4))

    def test_psrlq_uses_the_low_64_bits_of_the_source(self):
        m = run(x86_115, PSRLQ, {1: (1 << 64) | 4, 2: 0xF0})
        self.assertEqual(m.xmm[2], 0x0F)

    def test_logical_shift_beyond_the_lane_width_zeroes(self):
        m = run(x86_115, PSLLW, {1: 20, 2: pack([1, 0xFFFF], 2)})
        self.assertEqual(m.xmm[2], 0)


if __name__ == "__main__":
    unittest.main()
