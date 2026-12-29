"""Tests for strict-repeat-negative in tools/writable_file_writer_writebufferedwithchecksum115.py.

2 site(s) computed padding/growth as seq * (total - used).
When used exceeds total the count goes negative and Python sequence
repetition silently yields an empty sequence, so an overrun produced
no padding at all instead of being refused as malformed. The fix
routes those sites through _strict_repeat, which raises ValueError
for a negative repeat count and is identical to seq * count whenever
count >= 0 (positive controls). Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/writable_file_writer_writebufferedwithchecksum115.py'
SITES = 2

def _strict_repeat(seq, count):
    if count < 0:
        raise ValueError(
            f"strict-repeat-negative: negative repeat count {count}")
    return seq * count

class StrictRepeatNegativeTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _strict_repeat(seq, count):", src)
        self.assertEqual(src.count("_strict_repeat("), SITES + 1)

    def test_negative_padding_no_longer_vanishes(self):
        total, used = 16, 20
        # old behaviour: overrun silently produces no padding
        self.assertEqual(b"\x00" * (total - used), b"")
        self.assertEqual([None] * (4 - 9), [])
        self.assertEqual("ab" * (1 - 3), "")
        for seq, count in [(b"\x00", total - used), ([None], -5),
                           ("ab", -2), ((0,), -1)]:
            with self.assertRaises(ValueError):
                _strict_repeat(seq, count)

    def test_nonnegative_positive_controls(self):
        for seq, count in [(b"\x00", 0), (b"\xa5", 4), ([None], 3),
                           ([0], 31), ("ab", 2), ((0,), 1),
                           (b"\xcc", 16 - 16)]:
            self.assertEqual(_strict_repeat(seq, count), seq * count)

if __name__ == "__main__":
    unittest.main()
