"""Regression: branch() must reject targets outside the u64 address space."""
from pathlib import Path
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import abci_res_variants115 as subject


class _Image:
    def __init__(self, raw):
        self.raw = raw

    def read(self, va, size):
        return self.raw[:size]

    def offset(self, va, size):
        return 0


class BranchTargetRangeTest(unittest.TestCase):
    def test_negative_target_rejected(self):
        # je -128 at VA 0: target would be -126.
        with self.assertRaises(ValueError):
            subject.branch(_Image(b'\x74\x80'), 0)

    def test_target_past_u64_rejected(self):
        # je +127 at the last two bytes of the address space.
        with self.assertRaises(ValueError):
            subject.branch(_Image(b'\x74\x7f'), (1 << 64) - 2)

    def test_near_branch_negative_target_rejected(self):
        with self.assertRaises(ValueError):
            subject.branch(_Image(b'\x0f\x84\x00\x00\x00\x80'), 0x1000)

    def test_in_range_target_unchanged(self):
        row = subject.branch(_Image(b'\x74\x05'), 0x1000)
        self.assertEqual(row['target'], 0x1007)
        self.assertEqual(row['kind'], 'je')


if __name__ == '__main__':
    unittest.main()
