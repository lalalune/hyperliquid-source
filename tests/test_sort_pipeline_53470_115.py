"""Model tests for the node #115 sort pipeline
(RE-001-sort-pipeline-53470-115).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which imports every test_*
function here and runs it. Elements are (key, serial) pairs: the
key stands in for the int32 the virtual slot +0x30 returns, and
the serial stands in for the tie-break the virtual slot +0x10
returns the sign of. The order the model must produce is
(key, serial) ascending.
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.sort_pipeline_53470_115 import (
    INLINE_CAPACITY, THRESHOLD, SsoList, adjust_heap, depth_limit,
    heapsort, insertion_sort, introsort_loop, less_than,
    median_to_first, partition, sort_entry, swap_elements,
    unguarded_linear_insert,
)


def _key(elem):
    return elem[0]


def _tiebreak(a, b):
    return (a[1] > b[1]) - (a[1] < b[1])


def _sorted(elements):
    return sorted(elements, key=lambda e: (e[0], e[1]))


def _check_sorted(container, expected):
    assert container.data == expected, (
        "got %r, want %r" % (container.data, expected))


def test_depth_limit_matches_bsr_doubling():
    assert depth_limit(1) == 0
    assert depth_limit(2) == 2
    assert depth_limit(3) == 2
    assert depth_limit(4) == 4
    assert depth_limit(16) == 8
    assert depth_limit(17) == 8
    assert depth_limit(32) == 10
    assert depth_limit(1000) == 18


def test_sso_addressing_boundary():
    c = SsoList(range(40))
    assert c.address_kind(0) == "inline"
    assert c.address_kind(31) == "inline"
    assert c.address_kind(32) == "heap"
    assert c.address_kind(39) == "heap"
    assert c.slot(31) == 31
    assert c.slot(32) == 32


def test_swap_across_addressing_kinds():
    c = SsoList(list(range(40)))
    swap_elements(c, 0, 39)
    assert c.slot(0) == 39 and c.slot(39) == 0
    swap_elements(c, 31, 32)
    assert c.slot(31) == 32 and c.slot(32) == 31
    swap_elements(c, 5, 5)
    assert c.slot(5) == 5


def test_predicate_key_then_tiebreak():
    assert less_than((1, 0), (2, 0), _key, _tiebreak) == 1
    assert less_than((2, 0), (1, 0), _key, _tiebreak) == 0
    assert less_than((1, 0), (1, 1), _key, _tiebreak) == 1
    assert less_than((1, 1), (1, 0), _key, _tiebreak) == 0
    assert less_than((1, 0), (1, 0), _key, _tiebreak) == 0


def test_flag_and_empty_guards():
    c = SsoList([(2, 0), (1, 0)])
    assert sort_entry(c, True, _key, _tiebreak) is False
    assert c.data == [(2, 0), (1, 0)]
    assert sort_entry(SsoList([]), False, _key, _tiebreak) is False
    single = SsoList([(7, 0)])
    assert sort_entry(single, False, _key, _tiebreak) is True
    assert single.data == [(7, 0)]


def test_native_width_flag_key_and_tiebreak():
    # Entry 0x5d5348e is `test %dl,%dl`: only the flag's low byte
    # gates the sort, so 0x100 sorts and 0x101 does not.
    c = SsoList([(2, 0), (1, 0)])
    assert sort_entry(c, 0x100, _key, _tiebreak) is True
    assert c.data == [(1, 0), (2, 0)]
    c = SsoList([(2, 0), (1, 0)])
    assert sort_entry(c, 0x101, _key, _tiebreak) is False
    assert c.data == [(2, 0), (1, 0)]
    # Predicate 0x5d4a8a0/0x5d4a8a7 is `cmp %edx,%r12d` / `jb`:
    # keys compare as unsigned 32-bit patterns, so -1 (0xffffffff)
    # is greater than 1, and 2**32 reads as key 0.
    assert less_than((-1, 0), (1, 0), _key, _tiebreak) == 0
    assert less_than((1, 0), (-1, 0), _key, _tiebreak) == 1
    assert less_than((2 ** 32, 0), (1, 0), _key, _tiebreak) == 1
    # Equal 32-bit key patterns fall through to the tie-break even
    # when the full-width values differ.
    assert less_than((2 ** 32 + 5, 0), (5, 1), _key, _tiebreak) == 1
    # Tie-break 0x5d4a8d2 is `shr $0x1f,%eax`: bit 31 of the
    # 32-bit result decides, not the full-width sign.
    assert less_than((5, 0), (5, 0), _key,
                     lambda a, b: 2 ** 31) == 1
    assert less_than((5, 0), (5, 0), _key,
                     lambda a, b: -(2 ** 32)) == 0


def test_sort_small_sizes():
    for n in (2, 3, 5, 15, 16):
        rng = random.Random(1000 + n)
        elements = [(rng.randrange(5), i) for i in range(n)]
        c = SsoList(elements)
        assert sort_entry(c, False, _key, _tiebreak) is True
        _check_sorted(c, _sorted(elements))


def test_sort_threshold_boundary():
    for n in (17, 31, 32, 33, 40):
        rng = random.Random(2000 + n)
        elements = [(rng.randrange(7), i) for i in range(n)]
        c = SsoList(elements)
        assert sort_entry(c, False, _key, _tiebreak) is True
        _check_sorted(c, _sorted(elements))


def test_sort_large_random_and_adversarial():
    rng = random.Random(42)
    for n in (100, 200, 500):
        elements = [(rng.randrange(50), i) for i in range(n)]
        c = SsoList(elements)
        assert sort_entry(c, False, _key, _tiebreak) is True
        _check_sorted(c, _sorted(elements))
    for n in (100, 200):
        elements = [(i, 0) for i in range(n)]  # already sorted
        c = SsoList(elements)
        sort_entry(c, False, _key, _tiebreak)
        _check_sorted(c, _sorted(elements))
        elements = [(n - i, 0) for i in range(n)]  # reversed
        c = SsoList(elements)
        sort_entry(c, False, _key, _tiebreak)
        _check_sorted(c, _sorted(elements))
        elements = [(3, i) for i in range(n)]  # all equal keys
        c = SsoList(elements)
        sort_entry(c, False, _key, _tiebreak)
        _check_sorted(c, _sorted(elements))


def test_sort_is_a_permutation():
    rng = random.Random(7)
    elements = [(rng.randrange(10), i) for i in range(120)]
    c = SsoList(elements)
    sort_entry(c, False, _key, _tiebreak)
    assert sorted(c.data) == sorted(elements)


def test_partition_cut_property():
    rng = random.Random(99)
    for trial in range(20):
        n = rng.randrange(20, 80)
        elements = [(rng.randrange(20), i) for i in range(n)]
        c = SsoList(elements)
        median_to_first(c, 0, n, _key, _tiebreak)
        cut = partition(c, 0, n, _key, _tiebreak)
        assert 1 <= cut <= n
        pivot = c.data[0]
        for i in range(cut):
            assert not less_than(pivot, c.data[i], _key, _tiebreak), (
                "left of cut greater than pivot: %r vs %r"
                % (c.data[i], pivot))
        assert sorted(c.data) == sorted(elements)


def test_introsort_loop_plus_insertion_tail():
    rng = random.Random(1234)
    for n in (17, 50, 300):
        elements = [(rng.randrange(30), i) for i in range(n)]
        c = SsoList(elements)
        introsort_loop(c, 0, n, depth_limit(n), _key, _tiebreak)
        # Ranges of 16 or fewer are left for the insertion tail.
        insertion_sort(c, 0, n, _key, _tiebreak)
        _check_sorted(c, _sorted(elements))


def test_heapsort_fallback_sorts_alone():
    rng = random.Random(555)
    for n in (17, 64, 150):
        elements = [(rng.randrange(40), i) for i in range(n)]
        c = SsoList(elements)
        heapsort(c, 0, n, _key, _tiebreak)
        _check_sorted(c, _sorted(elements))
        # Zero depth forces the fallback inside the loop.
        elements = [(rng.randrange(40), i) for i in range(n)]
        c = SsoList(elements)
        introsort_loop(c, 0, n, 0, _key, _tiebreak)
        insertion_sort(c, 0, n, _key, _tiebreak)
        _check_sorted(c, _sorted(elements))


def test_adjust_heap_sifts_value_down():
    elements = [(9, 0), (1, 1), (8, 2), (2, 3), (7, 4),
                (3, 5), (6, 6)]
    c = SsoList(elements)
    adjust_heap(c, 0, 0, len(elements), c.slot(0), _key, _tiebreak)
    assert c.slot(0) == (9, 0)
    assert sorted(c.data) == sorted(elements)


def test_insertion_pass_and_step():
    elements = [(5, 0), (2, 1), (4, 2), (1, 3), (3, 4)]
    c = SsoList(elements)
    insertion_sort(c, 0, len(elements), _key, _tiebreak)
    _check_sorted(c, _sorted(elements))
    elements = [(1, 0), (2, 1), (4, 2), (5, 3), (0, 4)]
    c = SsoList(elements)
    unguarded_linear_insert(c, 4, _key, _tiebreak)
    assert c.data == [(0, 4), (1, 0), (2, 1), (4, 2), (5, 3)]


def test_insertion_pass_first_element_path():
    # The shift arm: an element smaller than the first goes to lo.
    elements = [(4, 0), (5, 1), (1, 2), (6, 3)]
    c = SsoList(elements)
    insertion_sort(c, 0, len(elements), _key, _tiebreak)
    _check_sorted(c, _sorted(elements))


def test_native_width_exactness():
    c = SsoList([(1, 0), (2, 1)])
    for make in (lambda: depth_limit(True),
                 lambda: depth_limit(0),
                 lambda: depth_limit(-1),
                 lambda: depth_limit((1 << 64) + 8),
                 lambda: c.slot(True),
                 lambda: c.slot(-1),
                 lambda: c.store(1.0, (9, 9)),
                 lambda: less_than((1, 0), (2, 0),
                                   lambda e: True, lambda a, b: 0),
                 lambda: sort_entry(c, 1.0, _key, _tiebreak)):
        try:
            make()
        except (ValueError, IndexError):
            pass
        else:
            raise AssertionError("accepted non-exact spelling")
    assert c.data == [(1, 0), (2, 1)]


def test_sort_entry_refuses_noncallable_comparators_before_swaps():
    # The first insertion shifts (1, 0) ahead of (2, 0); the equal
    # keys at (1, 1)/(1, 0) are where a non-callable tiebreak used
    # to raise TypeError with the container already mutated.
    for key, tiebreak in ((_key, None), (None, _tiebreak)):
        c = SsoList([(2, 0), (1, 0), (1, 1)])
        try:
            sort_entry(c, False, key, tiebreak)
        except ValueError:
            pass
        else:
            raise AssertionError("non-callable comparator accepted")
        assert c.data == [(2, 0), (1, 0), (1, 1)]
    # The flag-set and empty arms sort nothing and leave both
    # comparators unread.
    c = SsoList([(2, 0), (1, 0)])
    assert sort_entry(c, True, None, None) is False
    assert c.data == [(2, 0), (1, 0)]
    assert sort_entry(SsoList([]), False, None, None) is False
    # A deleted/replaced data slot refuses instead of crashing
    # with AttributeError/TypeError part-way through the sort.
    c = SsoList([(2, 0), (1, 0)])
    del c.data
    try:
        sort_entry(c, False, _key, _tiebreak)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted data slot accepted")



def test_slot_refusals_do_not_repr_the_refused_value():
    class Exploding:
        def __repr__(self):
            raise RuntimeError("boom")

    c = SsoList([(1, 0), (2, 1)])
    for make in (lambda: c.slot(Exploding()),
                 lambda: c.store(Exploding(), (9, 9)),
                 lambda: c.address_kind(Exploding())):
        try:
            make()
        except IndexError:
            pass
        else:
            raise AssertionError("exploding index not refused")
    assert c.data == [(1, 0), (2, 1)]


def test_introsort_loop_recurses_right_half_before_left_half():
    # 0x5d4c650..0x5d4c6aa passes [cut, hi) into the recursive call at 0x5d4c682
    # and tail-loops [lo, cut). With two halves both > 16 elements, post-partition
    # comparisons must visit right-half keys before left-half keys.
    from tools.sort_pipeline_53470_115 import SsoList, introsort_loop, partition, median_to_first
    items = [(i, 0) for i in range(40, 0, -1)]
    probe = SsoList(list(items))
    median_to_first(probe, 0, len(items), lambda x: x[0], lambda a, b: 0)
    cut = partition(probe, 0, len(items), lambda x: x[0], lambda a, b: 0)
    assert cut > 16 and len(items) - cut > 16
    pivot_val = min(x[0] for x in probe.data[cut:])

    seen_after_first = []
    c = SsoList(list(items))
    def rec_key(elem):
        seen_after_first.append(elem[0])
        return elem[0]

    dry_calls = [0]
    dry = SsoList(list(items))
    median_to_first(dry, 0, len(items), lambda e: (dry_calls.__setitem__(0, dry_calls[0] + 1), e[0])[1], lambda a, b: 0)
    partition(dry, 0, len(items), lambda e: (dry_calls.__setitem__(0, dry_calls[0] + 1), e[0])[1], lambda a, b: 0)

    introsort_loop(c, 0, len(items), 10, rec_key, lambda a, b: 0)
    post = seen_after_first[dry_calls[0]:]
    assert post, "expected recursive comparisons after first partition"
    assert post[0] >= pivot_val, f"expected right-half key >= {pivot_val}, got {post[0]}"


import unittest as _unittest_2015
def _pinned_constants_refused_2015():
    # INLINE_CAPACITY rebound to 16 moved the inline/heap boundary to
    # slot 16; INLINE_CAPACITY deleted was never read by sort_entry.
    from tools import sort_pipeline_53470_115 as mod
    names = ('THRESHOLD', 'INLINE_CAPACITY',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            (mod.sort_entry(mod.SsoList([(3, 0), (1, 0), (2, 0)]), 0, lambda e: e[0], lambda a, b: 0), mod.SsoList(range(40)).address_kind(31))
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.INLINE_CAPACITY = 16
        try:
            refused()
        finally:
            mod.INLINE_CAPACITY = saved['INLINE_CAPACITY']
        del mod.INLINE_CAPACITY
        try:
            refused()
        finally:
            mod.INLINE_CAPACITY = saved['INLINE_CAPACITY']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    c = mod.SsoList([(3, 0), (1, 0), (2, 0)])
    assert mod.sort_entry(c, 0, lambda e: e[0],
                          lambda a, b: 0) is True
    assert c.data == [(1, 0), (2, 0), (3, 0)]
    wide = mod.SsoList(range(40))
    assert wide.address_kind(31) == 'inline'
    assert wide.address_kind(32) == 'heap'



class PinnedConstantsRefused2015(_unittest_2015.TestCase):
    def test_pinned_constants_refused_2015(self):
        _pinned_constants_refused_2015()
