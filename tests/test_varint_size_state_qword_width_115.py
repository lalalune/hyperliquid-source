import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import varint_size_state_115 as tool  # noqa: E402

U64 = (1 << 64) - 1


class ModelQwordWidthTest(unittest.TestCase):
    def test_negative_value_is_its_low_qword(self):
        # -1 spelled as a qword is U64: a 9-byte varint, not 1 byte.
        self.assertEqual(tool.model(-1, 0), "O\t9")

    def test_wide_value_wraps_to_low_qword(self):
        # 1<<64 spelled as a qword is 0: a 1-byte varint, not 9.
        self.assertEqual(tool.model(1 << 64, 0), "O\t1")

    def test_negative_count_is_the_full_counter(self):
        # Counter qword -1 is U64: already at the cap, panic arm.
        self.assertEqual(tool.model(0, -1), "P\t%d" % U64)

    def test_wide_count_wraps_to_low_qword(self):
        # Counter spelled U64+5 is the qword 4: 4 + 1-byte varint.
        self.assertEqual(tool.model(0, U64 + 5), "O\t5")

    def test_in_width_unchanged(self):
        self.assertEqual(tool.model(250, 0), "O\t1")
        self.assertEqual(tool.model(251, 0), "O\t3")
        self.assertEqual(tool.model(0, U64), "P\t%d" % U64)
        self.assertEqual(tool.model(251, U64 - 2), "P\t%d" % (U64 - 1))
        with self.assertRaises(ValueError):
            tool.model(True, 0)
        with self.assertRaises(ValueError):
            tool.model(0, 1.0)


if __name__ == "__main__":
    unittest.main()
