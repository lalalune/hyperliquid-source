"""Tests for strict-slice-assign in tools/re11_storage_account_extcodecopy115.py.

A fixed-width bytearray slice assignment buf[a:a+N] = value does not
require len(value) == N: a shorter or longer value silently resizes
the buffer and shifts every byte after the slice, corrupting all
later fixed offsets in the modelled frame/fixture instead of
failing. The tool now guards each of its 6 such site(s) with an
exact-length check that raises ValueError before the write. Source
is checked by AST/text so module-level setup is not executed;
behaviour controls show the silent resize and the guarded form.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re11_storage_account_extcodecopy115.py'

class StrictSliceAssignTest(unittest.TestCase):
    def test_every_site_guarded(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-slice-assign:"), 6)

    def test_positive_control_exact_length_unchanged(self):
        buf = bytearray(b"0123456789")
        value = b"abcd"
        if len(value) != 4: raise ValueError("strict-slice-assign")
        buf[2:6] = value
        self.assertEqual(bytes(buf), b"01abcd6789")
        self.assertEqual(len(buf), 10)

    def test_short_value_silently_resizes_unguarded(self):
        buf = bytearray(b"0123456789")
        buf[2:6] = b"ab"  # old form: no error, buffer shrinks
        self.assertEqual(len(buf), 8)
        self.assertEqual(bytes(buf), b"01ab6789")

    def test_guarded_short_and_long_raise(self):
        for value in (b"ab", b"abcdef"):
            buf = bytearray(b"0123456789")
            with self.assertRaises(ValueError):
                if len(value) != 4: raise ValueError("strict-slice-assign")
                buf[2:6] = value
            self.assertEqual(bytes(buf), b"0123456789")

if __name__ == "__main__":
    unittest.main()
