import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class OrpsTests(unittest.TestCase):
    def test_decode_0f_56_is_orps_and_66_form_stays_orpd(self):
        row = x86_115.decode(window([0x0F, 0x56, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("orps", 3, 16))
        row = x86_115.decode(window([0x66, 0x0F, 0x56, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("orpd", 4, 16))

    def test_orps_ors_all_128_bits(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x0F0F0F0F_00FF00FF_11223344_55667788
        machine.xmm[1] = 0xF0F0F0F0_FFFF0000_AABBCCDD_99AABBCC
        machine.step(x86_115.decode(window([0x0F, 0x56, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], 0xFFFFFFFF_FFFF00FF_BBBBFFDD_DDEEFFCC)

    def test_orps_with_zero_dest_keeps_source(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0
        machine.xmm[1] = 0x0123456789ABCDEF_FEDCBA9876543210
        machine.step(x86_115.decode(window([0x0F, 0x56, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], 0x0123456789ABCDEF_FEDCBA9876543210)


if __name__ == "__main__":
    unittest.main()
