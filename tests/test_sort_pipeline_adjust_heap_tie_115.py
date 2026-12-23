"""adjust_heap push-up must not lift a value past an equal parent.

Elements are (key, identity); the tiebreak dword is 0 both ways, so
equal keys are equal under the predicate (less_than is 0 in both
directions), as when the secondary values also tie. The pinned
__adjust_heap/__push_heap moves a parent down only when the parent
is strictly less than the value.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.sort_pipeline_53470_115 import SsoList, adjust_heap, heapsort


def _key(elem):
    return elem[0]


def _tiebreak(a, b):
    return 0


def test_adjust_heap_equal_parent_stays_above_value():
    # Sift-down: right child wins the tie and moves to the root,
    # leaving the hole at index 2. Push-up: that equal parent is
    # not strictly less than the value, so the value stays at 2.
    elements = [(5, "v"), (5, "L"), (5, "R")]
    c = SsoList(elements)
    adjust_heap(c, 0, 0, len(elements), c.slot(0), _key, _tiebreak)
    assert c.data == [(5, "R"), (5, "L"), (5, "v")]


def test_adjust_heap_strictly_smaller_parent_still_moves_down():
    elements = [(5, "v"), (3, "L"), (4, "R")]
    c = SsoList(elements)
    adjust_heap(c, 0, 0, len(elements), c.slot(0), _key, _tiebreak)
    assert c.data == [(5, "v"), (3, "L"), (4, "R")]


def test_heapsort_equal_keys_still_sorted_permutation():
    elements = [(5, "a"), (5, "b"), (1, "c"), (5, "d"), (1, "e")]
    c = SsoList(elements)
    heapsort(c, 0, len(elements), _key, _tiebreak)
    assert [e[0] for e in c.data] == [1, 1, 5, 5, 5]
    assert sorted(c.data) == sorted(elements)
