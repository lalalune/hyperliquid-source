import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import slow_abci_block_sender_115 as packet


class ExtentTests(unittest.TestCase):
    def test_single_covering_fde(self):
        fdes = [{'start': 0x1000, 'end': 0x1100},
                {'start': 0x2000, 'end': 0x2100}]
        self.assertEqual(packet.extent(fdes, 0x1080), (0x1000, 0x1100))

    def test_duplicate_covering_fde_raises(self):
        fdes = [{'start': 0x1000, 'end': 0x1100},
                {'start': 0x1000, 'end': 0x1100}]
        with self.assertRaises(ValueError):
            packet.extent(fdes, 0x1080)

    def test_narrower_overlapping_fde_first_raises(self):
        # First-wins returned the narrow window, shrinking the
        # range bind() scans for capacity reads / immediate 5000.
        fdes = [{'start': 0x1000, 'end': 0x1040},
                {'start': 0x1000, 'end': 0x1100}]
        with self.assertRaises(ValueError):
            packet.extent(fdes, 0x1020)

    def test_no_covering_fde_raises(self):
        with self.assertRaises(ValueError):
            packet.extent([{'start': 0x1000, 'end': 0x1100}], 0x2000)

    def test_malformed_record_raises(self):
        with self.assertRaises(ValueError):
            packet.extent([{'start': 0x1100, 'end': 0x1000}], 0x1080)


if __name__ == '__main__':
    unittest.main()
