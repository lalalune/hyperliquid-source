import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as target  # noqa: E402


class DecimalScaledShiftOfTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.flags = [False, False, False, False]
        m.pc = 0x1000
        return m

    def test_1bit_shift_sets_of_for_shl_shr_sar(self):
        m = self.make_machine()
        self.assertEqual(m.shift(4, 0x4000_0000_0000_0000, 1, 64), 0x8000_0000_0000_0000)
        self.assertEqual((m.flags[0], m.flags[3]), (False, True))
        self.assertEqual(m.shift(4, 0xC000_0000_0000_0000, 1, 64), 0x8000_0000_0000_0000)
        self.assertEqual((m.flags[0], m.flags[3]), (True, False))
        self.assertEqual(m.shift(5, 0x8000_0000_0000_0000, 1, 64), 0x4000_0000_0000_0000)
        self.assertEqual((m.flags[0], m.flags[3]), (False, True))
        self.assertEqual(m.shift(5, 0x7FFF_FFFF_FFFF_FFFF, 1, 64), 0x3FFF_FFFF_FFFF_FFFF)
        self.assertEqual((m.flags[0], m.flags[3]), (True, False))
        self.assertEqual(m.shift(7, 0x8000_0000_0000_0001, 1, 64), 0xC000_0000_0000_0000)
        self.assertEqual((m.flags[0], m.flags[3]), (True, False))
        m.shift(4, 0x4000_0000_0000_0000, 2, 64)
        self.assertIsNone(m.flags[3])


if __name__ == "__main__":
    unittest.main()
