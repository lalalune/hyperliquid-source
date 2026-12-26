"""Regression: decode_edge must reject targets outside the u64 space."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import abci_prune_path115 as subject


def sections(address):
    return [{'name': '.text', 'type': 1, 'flags': 6,
             'address': address, 'offset': 0, 'size': 16}]


class DecodeEdgeTargetRangeTest(unittest.TestCase):
    def test_call_target_past_u64_rejected(self):
        data = bytes([0xe8, 0xff, 0xff, 0xff, 0x7f]) + bytes(11)
        va = (1 << 64) - 16
        with self.assertRaises(ValueError):
            subject.decode_edge(data, sections(va), va, 'call')

    def test_short_jump_negative_target_rejected(self):
        data = bytes([0xeb, 0x80]) + bytes(14)
        with self.assertRaises(ValueError):
            subject.decode_edge(data, sections(0), 0, 'jump')

    def test_short_branch_negative_target_rejected(self):
        data = bytes([0x74, 0x80]) + bytes(14)
        with self.assertRaises(ValueError):
            subject.decode_edge(data, sections(0), 0, 'branch')

    def test_in_range_target_unchanged(self):
        data = bytes([0xe8, 0x05, 0x00, 0x00, 0x00]) + bytes(11)
        raw, target = subject.decode_edge(data, sections(0x1000), 0x1000,
                                          'call')
        self.assertEqual(target, 0x100a)


if __name__ == '__main__':
    unittest.main()
