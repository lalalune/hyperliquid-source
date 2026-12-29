import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from node115_adjacent_key_last import equality_mask


class EqualityMaskExactBytesTest(unittest.TestCase):
    def test_str_and_list_spellings_refused(self):
        for a, b in [('A' * 32, 'A' * 32), ([65] * 32, [65] * 32),
                     (bytearray(32), bytes(32))]:
            with self.assertRaises(ValueError):
                equality_mask(a, b)

    def test_bytes_records_unchanged(self):
        self.assertEqual(equality_mask(bytes(32), bytes(32)), 0xFFFF)
        b = bytes([1]) + bytes(31)
        self.assertEqual(equality_mask(bytes(32), b), 0xFFFE)


if __name__ == '__main__':
    unittest.main()
