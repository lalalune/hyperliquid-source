"""Tests for strict-prev-index in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

1 site(s) used a bare seq[index - k] subscript. When
index < k that subscript is negative and Python wraps it to the
LAST element, so a before-first position silently read the tail
row/byte instead of being refused as malformed. The fix routes
those sites through _strict_prev, which raises IndexError for a
before-first index and is identical to seq[index - k] whenever
index >= k (positive controls). Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
SITES = 1

def _strict_prev(seq, index, back=1):
    if index < back:
        raise IndexError(f"before-first index {index} - {back}")
    return seq[index - back]

class StrictPrevIndexTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _strict_prev(seq, index, back=1):", src)
        # one definition plus one call per converted site
        self.assertEqual(src.count("_strict_prev("), SITES + 1)

    def test_before_first_no_longer_wraps_to_last(self):
        rows = ["first", "second", "last"]
        raw = bytes([0x40, 0x8B, 0xFF])
        # old behaviour: before-first wraps to the tail
        self.assertEqual(rows[0 - 1], "last")
        self.assertEqual(raw[0 - 1], 0xFF)
        self.assertEqual(rows[1 - 2], "last")
        self.assertEqual(("ah", "ch", "dh", "bh")[0 - 4], "ah")
        # new behaviour: refused
        for seq, idx, back in [(rows, 0, 1), (raw, 0, 1), (rows, 1, 2),
                               (("ah", "ch", "dh", "bh"), 0, 4)]:
            with self.assertRaises(IndexError):
                _strict_prev(seq, idx, back)

    def test_in_range_positive_controls(self):
        rows = ["first", "second", "last"]
        raw = bytes([0x40, 0x8B, 0xFF])
        for seq, idx, back in [(rows, 1, 1), (rows, 3, 1), (rows, 2, 2),
                               (raw, 2, 2), (("ah", "ch", "dh", "bh"), 7, 4),
                               ("abc", 1, 1)]:
            self.assertEqual(_strict_prev(seq, idx, back), seq[idx - back])

if __name__ == "__main__":
    unittest.main()
