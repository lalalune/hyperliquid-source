import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class AndnpsTests(unittest.TestCase):
    def test_decode_0f_55_is_andnps_and_66_form_stays_andnpd(self):
        row = x86_115.decode(window([0x0F, 0x55, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("andnps", 3, 16))
        row = x86_115.decode(window([0x66, 0x0F, 0x55, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("andnpd", 4, 16))

    def test_andnps_computes_not_dest_and_src_per_byte(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x0F0F0F0F_00FF00FF_11223344_55667788
        machine.xmm[1] = 0xF0F0F0F0_FFFF0000_AABBCCDD_99AABBCC
        machine.step(x86_115.decode(window([0x0F, 0x55, 0xC1]), 0))
        expected = (~0x0F0F0F0F_00FF00FF_11223344_55667788
                    & 0xF0F0F0F0_FFFF0000_AABBCCDD_99AABBCC)
        self.assertEqual(machine.xmm[0], expected & ((1 << 128) - 1))

    def test_upper_bits_stay_within_128_bits(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0
        machine.xmm[1] = (1 << 128) - 1
        machine.step(x86_115.decode(window([0x0F, 0x55, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], (1 << 128) - 1)


if __name__ == "__main__":
    unittest.main()
