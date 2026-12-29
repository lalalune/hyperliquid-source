"""Tests for strict-all in tools/node115_indirect_triplet_insertion.py.

2 gate site(s) used bare all(...) over a collection that can be
empty (require(all(...)), if not all(...), or assert all(...)).
all([]) is True, so an empty collection -- no values, no checks,
no rows -- passed the gate vacuously and the tool proceeded as if
the evidence had been verified. The fix routes those sites through
_strict_all, which is False on empty and identical to all() on any
non-empty iterable (positive controls). Source is checked by text
so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_indirect_triplet_insertion.py'
SITES = 2

def _strict_all(iterable):
    items = list(iterable)
    return bool(items) and all(items)

class StrictAllTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _strict_all(iterable):", src)
        # one definition plus one call per converted gate site
        self.assertEqual(src.count("_strict_all("), SITES + 1)

    def test_empty_no_longer_vacuous(self):
        # old behaviour: empty gate passed
        self.assertTrue(all([]))
        self.assertTrue(all(type(v) is int for v in []))
        self.assertTrue(all(ch in "0123456789abcdef" for ch in ""))
        # new behaviour: empty gate is refused
        self.assertFalse(_strict_all([]))
        self.assertFalse(_strict_all(iter([])))
        self.assertFalse(_strict_all(type(v) is int for v in []))

    def test_nonempty_positive_controls(self):
        for xs in ([1, 2], [True], [1, 0], ["a"], [False], [0]):
            self.assertEqual(all(xs), _strict_all(xs))
        self.assertTrue(_strict_all(x > 0 for x in [1, 2]))
        self.assertFalse(_strict_all(x > 0 for x in [1, -1]))

if __name__ == "__main__":
    unittest.main()
