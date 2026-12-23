"""File-backed section boundaries for the #115 LU scaling verifier."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_f64_scaling as subject  # noqa: E402

DATA = bytes(0x300)
SECS = [{'type': 1, 'address': 0x1000, 'size': 0x100, 'offset': 0x200}]


class VaToOffsetExactTests(unittest.TestCase):
    def test_va_to_offset_exact_int_va(self):
        va_to_offset = subject._va_to_offset
        # Float va inside a section returned a float offset before
        # the fix; float va outside masked the mapping error with a
        # format-spec ValueError from the {va:#x} error path.
        for va in [True, float(0x1010), float(0x9999), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_offset(DATA, SECS, va)
        with self.assertRaisesRegex(ValueError, 'No file mapping'):
            va_to_offset(DATA, SECS, 0x9999)
        self.assertEqual(va_to_offset(DATA, SECS, 0x1000), 0x200)
        self.assertEqual(va_to_offset(DATA, SECS, 0x1010), 0x210)

    def test_file_backing_and_half_open_end(self):
        self.assertEqual(subject._va_to_offset(DATA, SECS, 0x10ff), len(DATA) - 1)
        with self.assertRaisesRegex(ValueError, 'outside the image'):
            subject._va_to_offset(DATA[:-1], SECS, 0x10ff)
        with self.assertRaisesRegex(ValueError, 'No file mapping'):
            subject._va_to_offset(DATA, SECS, 0x1100)
        with self.assertRaisesRegex(ValueError, 'No file mapping'):
            subject._va_to_offset(DATA, [dict(SECS[0], type=8)], 0x1000)


if __name__ == '__main__':
    unittest.main()
