import struct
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


ANDPS = [0x0F, 0x54, 0xC1]
ANDNPS = [0x0F, 0x55, 0xC1]
ORPS = [0x0F, 0x56, 0xC1]
ANDPD = [0x66, 0x0F, 0x54, 0xC1]
ANDNPD = [0x66, 0x0F, 0x55, 0xC1]
ORPD = [0x66, 0x0F, 0x56, 0xC1]


class BitwiseTests(unittest.TestCase):
    def test_decode_single_and_double_forms(self):
        for raw, op in ((ANDPS, "andps"), (ANDNPS, "andnps"), (ORPS, "orps"),
                        (ANDPD, "andpd"), (ANDNPD, "andnpd"), (ORPD, "orpd")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_andps_clears_bits_outside_the_mask(self):
        m = run(x86_115, ANDPS, {0: 0xFF00FF00FF00FF00FF00FF00FF00FF00, 1: 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F})
        self.assertEqual(m.xmm[0], 0x0F000F000F000F000F000F000F000F00)

    def test_orps_sets_bits(self):
        m = run(x86_115, ORPS, {0: 0xF0, 1: 0x0F << 96})
        self.assertEqual(m.xmm[0], 0xF0 | (0x0F << 96))

    def test_andnps_inverts_the_destination_before_the_and(self):
        m = run(x86_115, ANDNPS, {0: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF, 1: 0x123456789ABCDEF0})
        self.assertEqual(m.xmm[0], 0)

    def test_andnps_keeps_source_bits_missing_from_dest(self):
        m = run(x86_115, ANDNPS, {0: 0x0F, 1: 0xF0})
        self.assertEqual(m.xmm[0], 0xF0)

    def test_result_is_truncated_to_128_bits(self):
        m = run(x86_115, ANDNPS, {0: 0, 1: (1 << 128) - 1})
        self.assertEqual(m.xmm[0], (1 << 128) - 1)


if __name__ == "__main__":
    unittest.main()
