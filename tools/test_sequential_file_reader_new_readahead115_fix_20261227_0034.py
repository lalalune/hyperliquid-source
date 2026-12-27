import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sequential_file_reader_new_readahead115 as m

class T(unittest.TestCase):
    def test_roundup_wraps_at_64_bits(self):
        self.assertEqual(m.roundup(2**64 - 1, 4096), 0)
        self.assertEqual(m.roundup(8193, 4096), 12288)
        self.assertEqual(m.roundup(4096, 4096), 4096)
    def test_align_up_wraps_at_64_bits(self):
        self.assertEqual(m.align_up(2**64 - 8, 4096), 0)
        self.assertEqual(m.align_up(0x100000001, 4096), 0x100001000)

if __name__ == "__main__":
    unittest.main()
