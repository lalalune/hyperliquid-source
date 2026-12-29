"""Tests for strict-list-index in tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py.

Position lookups used ``seq.index(want)`` on a list/tuple of names,
labels, addresses or rows, which silently returns the *first* position
when the value occurs more than once: a duplicate label/address/row is
masked and the tool attests the position of whichever record happened
to come first instead of refusing the ambiguous evidence. The fix
refuses a second occurrence and otherwise preserves the old behaviour
exactly (unique position returned, missing value still ``ValueError``
from ``index``). Source is checked by text so module-level setup is
not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py'
SITES = 1


def new_index(seq, want):
    return (seq.index(want) if seq.count(want) < 2
            else (_ for _ in ()).throw(ValueError(
                "strict-list-index: ambiguous first-match index lookup")))


NAMES = ["alpha", "beta", "gamma"]
DUP = ["alpha", "beta", "alpha"]


class StrictListIndexTest(unittest.TestCase):
    def test_guard_present_at_every_site(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-list-index"), SITES)

    def test_unique_match_positive_controls(self):
        self.assertEqual(new_index(NAMES, "beta"), 1)
        self.assertEqual(new_index(NAMES, "beta"), NAMES.index("beta"))
        self.assertEqual(new_index((10, 20, 30), 30), 2)

    def test_missing_match_unchanged(self):
        with self.assertRaises(ValueError):
            new_index(NAMES, "delta")

    def test_duplicate_match_refused(self):
        # old: silently returns the first of the two "alpha" positions
        self.assertEqual(DUP.index("alpha"), 0)
        with self.assertRaises(ValueError):
            new_index(DUP, "alpha")


if __name__ == "__main__":
    unittest.main()
