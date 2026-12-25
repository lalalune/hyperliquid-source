"""Regression test for the partition step of tools/big_dispose_115.py.

Run (from the repository root):
    python3 tests/<this file>

__introsort_loop 0x5f053d0 steps its right-hand scan pointer at the top
of every partition pass (0x5f05498: lea -0x10(%rdi),%rax), so the slot
just swapped at 0x5f054c8..0x5f054e1 is never compared again. The
difference shows whenever that slot holds a pair equal to the pivot.

The expected cuts and array were obtained by executing the instruction
bytes in research/work-items/RE-001-big-dispose-115/introsort.txt and
adjust_heap.txt.
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import big_dispose_115 as m

CHECKS = 0


def check(condition, label):
    global CHECKS
    CHECKS += 1
    if not condition:
        raise AssertionError("check failed: %s" % label)


def test_equal_pairs_cut_in_the_middle():
    for count, want in ((17, 9), (32, 16), (64, 32)):
        pairs = [(5, 1)] * count
        cut = m._unguarded_partition(pairs, 0, count, pairs[0])
        check(cut == want, "%d equal pairs cut at %d, got %d"
              % (count, want, cut))


def test_introsort_loop_matches_binary_with_duplicates():
    # The three median candidates (slots 1, 8, 16) are distinct, and
    # both partitions are at most 16 pairs, so this is a single pass.
    keys = [2, 5, 5, 2, 3, 5, 4, 5, 1, 5, 1, 4, 3, 5, 2, 2, 4]
    want = [4, 2, 2, 2, 3, 2, 3, 4, 1, 1, 5, 5, 4, 5, 5, 5, 5]
    pairs = [(key, 0) for key in keys]
    m.introsort_loop(pairs, 0, len(pairs), m.depth_limit(len(pairs)))
    check(pairs == [(key, 0) for key in want],
          "introsort_loop array matches 0x5f053d0")


def test_sort_pairs_still_sorts_duplicates():
    rng = random.Random(115)
    for size in (17, 33, 64, 200):
        pairs = [(rng.randrange(5), rng.randrange(3)) for _ in range(size)]
        check(m.sort_pairs(list(pairs)) == sorted(pairs),
              "sort_pairs sorts %d pairs with duplicates" % size)


def main():
    test_equal_pairs_cut_in_the_middle()
    test_introsort_loop_matches_binary_with_duplicates()
    test_sort_pairs_still_sorts_duplicates()
    print("all %d checks passed" % CHECKS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
