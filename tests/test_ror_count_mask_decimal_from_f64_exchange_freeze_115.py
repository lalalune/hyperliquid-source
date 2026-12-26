import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_from_f64_115 as from_f64  # noqa: E402
import exchange_freeze_115 as exchange  # noqa: E402


class RorCountMaskTests(unittest.TestCase):
    def make(self, module):
        m = module.Machine.__new__(module.Machine)
        m.flags = [False, True, False, False, True]
        return m

    def test_from_f64_masks_count_to_six_bits(self):
        # Masked count 0 (spelled 0 or 64) is a no-op: the value and
        # every flag survive, as on hardware.
        for count in (0, 64, 128):
            m = self.make(from_f64)
            self.assertEqual(m.shift(1, 0x8000_0000_0000_0001, count, 64),
                             0x8000_0000_0000_0001)
            self.assertEqual(m.flags, [False, True, False, False, True])
        # 65 masks to 1, so the count-1 OF rule applies.
        m = self.make(from_f64)
        self.assertEqual(m.shift(1, 0x8000_0000_0000_0001, 65, 64),
                         0xC000_0000_0000_0000)
        self.assertEqual(m.flags, [True, True, False, False, True])
        # 130 masks to 2: OF is undefined for count > 1.
        m = self.make(from_f64)
        self.assertEqual(m.shift(1, 0x0123_4567_89AB_CDEF, 130, 64),
                         0xC048_D159_E26A_F37B)
        self.assertIsNone(m.flags[3])
        # A count outside the byte operand refuses instead of aliasing.
        m = self.make(from_f64)
        with self.assertRaises(Exception):
            m.shift(1, 1, -63, 64)
        # A non-byte count spelling (unknown None, float, bool, str)
        # refuses with the domain error, not a raw TypeError.
        for count in (None, 3.0, True, "3"):
            m = self.make(from_f64)
            with self.assertRaises(Exception) as ctx:
                m.shift(1, 1, count, 64)
            self.assertNotIsInstance(ctx.exception, TypeError)

    def test_exchange_freeze_masks_selected_count(self):
        # The selected immediates spelled 67/68 rotate by 3/4.
        m = self.make(exchange)
        self.assertEqual(m.shift(1, 0x0123_4567_89AB_CDEF, 67, 64),
                         0xE024_68AC_F135_79BD)
        self.assertEqual(m.flags, [True, True, False, None, True])
        m = self.make(exchange)
        self.assertEqual(m.shift(1, 0x0123_4567_89AB_CDEF, 68, 64),
                         0xF012_3456_789A_BCDE)
        # Masked count 0 is a no-op with the flags untouched.
        for count in (0, 64):
            m = self.make(exchange)
            self.assertEqual(m.shift(1, 0x0123_4567_89AB_CDEF, count, 64),
                             0x0123_4567_89AB_CDEF)
            self.assertEqual(m.flags, [False, True, False, False, True])
        # A masked count outside the selected domain still refuses,
        # as does a negative count spelling.
        for count in (65, 66, -61):
            m = self.make(exchange)
            with self.assertRaises(ValueError):
                m.shift(1, 0x0123_4567_89AB_CDEF, count, 64)
        # A non-byte count spelling (unknown None, float, bool, str)
        # refuses with ValueError, not a raw TypeError.
        for count in (None, 3.0, True, "3"):
            m = self.make(exchange)
            with self.assertRaises(ValueError):
                m.shift(1, 0x0123_4567_89AB_CDEF, count, 64)


if __name__ == "__main__":
    unittest.main()
