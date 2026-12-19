import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import asset_decimal_scale_115 as tool  # noqa: E402


class LadderByteWidthTest(unittest.TestCase):
    def test_wide_high_byte_reads_as_its_low_byte(self):
        # hi byte 0x05 spelled 0x105: diff 5, not a ladder panic.
        self.assertEqual(tool.ladder(0, 0x105), 100000)
        self.assertEqual(
            tool.rule_run(tool.mkcase(tool.POW, "w", lo=0, hi=0x105)),
            ("ret", 100000))

    def test_negative_low_byte_is_255_and_borrows(self):
        # lo byte 0xFF spelled -1, hi 4: u8 borrow panics.
        with self.assertRaises(tool.Rule):
            tool.ladder(-1, 4)
        self.assertEqual(
            tool.rule_run(tool.mkcase(tool.POW, "n", lo=-1, hi=4)),
            (tool.KIND_PANIC, "ladder"))

    def test_in_width_unchanged(self):
        self.assertEqual(tool.ladder(0, 5), 100000)
        self.assertEqual(tool.ladder(255, 255), 1)
        with self.assertRaises(tool.Rule):
            tool.ladder(0, 20)
        with self.assertRaises(ValueError):
            tool.ladder(0.0, 5)


if __name__ == "__main__":
    unittest.main()
