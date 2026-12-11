import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from build_mode_arg_selection import va_bytes

# Section A at VA 0x1000 (file offset 0), unrelated section B at
# VA 0x9000 immediately after A in the file (offset 4).
DATA = b'AAAABBBBCCCC'
SECS = [
    {'type': 1, 'address': 0x1000, 'size': 4, 'offset': 0},
    {'type': 1, 'address': 0x9000, 'size': 4, 'offset': 4},
]


class VaBytesBoundsTest(unittest.TestCase):
    def test_in_bounds_reads_unchanged(self):
        self.assertEqual(va_bytes(DATA, SECS, 0x1000, 4), b'AAAA')
        self.assertEqual(va_bytes(DATA, SECS, 0x1003, 1), b'A')
        self.assertEqual(va_bytes(DATA, SECS, 0x9000, 4), b'BBBB')

    def test_read_crossing_section_end_rejected(self):
        with self.assertRaises(ValueError):
            va_bytes(DATA, SECS, 0x1002, 4)

    def test_overlong_read_rejected_not_truncated(self):
        with self.assertRaises(ValueError):
            va_bytes(DATA, SECS, 0x1000, 100)

    def test_negative_size_rejected(self):
        with self.assertRaises(ValueError):
            va_bytes(DATA, SECS, 0x1000, -1)


if __name__ == '__main__':
    unittest.main()
