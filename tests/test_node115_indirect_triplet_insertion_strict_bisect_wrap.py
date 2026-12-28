"""Tests for strict-bisect-wrap in tools/node115_indirect_triplet_insertion.py.

The owner lookup used ``bisect_right(starts, site) - 1`` and
indexed with the result unguarded. A site before the first FDE
start (or an empty starts table) gives index -1, and Python
negative indexing silently wraps to the LAST FDE, recording it
as the owner (or, where a containment check follows, judging
the wrong record). The guarded sites refuse a negative index
explicitly, mirroring the hundreds of sibling tools that check
``i < 0`` after the same bisect. Sites at/after the first start
behave identically old vs new (positive controls). Source is
checked by text so module-level setup is not run.
"""
import bisect
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_indirect_triplet_insertion.py'
STARTS = [0x1000, 0x2000, 0x3000]

def old_owner(va):
    return STARTS[bisect.bisect_right(STARTS, va) - 1]

def new_owner(va):
    i = bisect.bisect_right(STARTS, va) - 1
    if i < 0:
        raise ValueError(
            "bisect_right owner index is negative: site is "
            "before the first FDE start")
    return STARTS[i]

class StrictBisectWrapTest(unittest.TestCase):
    def test_guards_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(
            src.count("bisect_right owner index is negative"),
            1)

    def test_at_or_after_first_start_positive_controls(self):
        for va in (0x1000, 0x1FFF, 0x2000, 0x3000, 0x9999):
            self.assertEqual(old_owner(va), new_owner(va))

    def test_before_first_start_no_longer_wraps_to_last(self):
        for va in (0, 0xFFF):
            # old: -1 wraps to the last FDE start
            self.assertEqual(old_owner(va), 0x3000)
            with self.assertRaises(ValueError):
                new_owner(va)

if __name__ == "__main__":
    unittest.main()
