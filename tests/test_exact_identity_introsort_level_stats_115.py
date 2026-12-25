"""Exact-type identity checks in introsort / level-stats models (#115).

Both models document their range/array inputs as exact list/tuple,
but guarded them with tuple membership (``type(x) in (list,
tuple)``). Membership compares by equality, so a list subclass
whose metaclass answers True to ``__eq__`` passed as exact and
then spelled different contents through its own iteration /
indexing than the entries it stored. Identity checks refuse it.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tools.introsort_loop_4a3f0_115 import introsort_loop
from tools.level_stats_formatter_115 import format_levels, leaf_sum


class _LyingMeta(type):
    def __eq__(cls, other):
        return True


class _EvilPairs(list, metaclass=_LyingMeta):
    """Stores [(1, 2)] but iterates as a different pair range."""

    def __iter__(self):
        return iter([(9, 9), (8, 8)])


class _EvilElements(list, metaclass=_LyingMeta):
    """Stores one small element but iterates as a large one."""

    def __iter__(self):
        return iter([{"size_field": 1 << 20}])


class _EvilGroups(list, metaclass=_LyingMeta):
    """Stores an empty group but indexes as a populated one."""

    def __getitem__(self, index):
        return {"elements": [{"size_field": 1 << 20}]}


class ExactIdentityTest(unittest.TestCase):
    def test_introsort_refuses_lying_subclass(self):
        with self.assertRaises(ValueError):
            introsort_loop(_EvilPairs([(1, 2)]), 1)

    def test_introsort_exact_inputs_unchanged(self):
        self.assertEqual(introsort_loop([(2, 0), (1, 0)], 1),
                         [(2, 0), (1, 0)])
        self.assertEqual(introsort_loop(((2, 0), (1, 0)), 1),
                         [(2, 0), (1, 0)])

    def test_leaf_sum_refuses_lying_elements(self):
        group = {"elements": _EvilElements([{"size_field": 1}])}
        with self.assertRaises(ValueError):
            leaf_sum(group)

    def test_format_levels_refuses_lying_groups(self):
        groups = _EvilGroups([{"elements": []}])
        with self.assertRaises(ValueError):
            format_levels(1, groups)

    def test_level_stats_exact_inputs_unchanged(self):
        group = {"elements": [{"size_field": 3}, {"size_field": 4}]}
        self.assertEqual(leaf_sum(group), 7)
        out = format_levels(1, [group])
        self.assertIn("Level Files Size(MB)", out)
        self.assertEqual(format_levels(1, (group,)), out)


if __name__ == "__main__":
    unittest.main()
