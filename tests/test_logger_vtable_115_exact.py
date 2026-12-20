"""Exact timestamp/log-line input guards for the logger model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import logger_vtable_115 as subject


class SubStr(str):
    pass


class ExactTextTests(unittest.TestCase):
    def test_timestamp_fields_must_be_exact_ints(self):
        with self.assertRaisesRegex(ValueError, "exact integer"):
            subject.timestamp_prefix(True, 11, 8, 4, 5, 45, 1, 7)
        with self.assertRaisesRegex(ValueError, "exact integer"):
            subject.timestamp_prefix(2026, 11, 8, 4, 5, 45.9, 1, 7)
        self.assertEqual(
            subject.timestamp_prefix(2026, 11, 8, 4, 5, 45, 123456, 789),
            "2026/11/08-04:05:45.123456 789 ")

    def test_log_line_and_writer_error_must_be_exact_text(self):
        with self.assertRaisesRegex(ValueError, "exact text"):
            subject.ensure_trailing_newline(SubStr("abc"))
        with self.assertRaisesRegex(ValueError, "exact text"):
            subject.ensure_trailing_newline(b"abc")
        with self.assertRaisesRegex(ValueError, "exact text"):
            subject.close_error_message(None)
        self.assertEqual(subject.ensure_trailing_newline("abc"), "abc\n")
        self.assertEqual(
            subject.close_error_message("disk full"),
            "Close of log file failed with error:disk full")


if __name__ == "__main__":
    unittest.main()
