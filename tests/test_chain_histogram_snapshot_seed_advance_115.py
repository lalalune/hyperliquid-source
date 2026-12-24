"""Every 0x605f340 insert advances the per-thread seed.

All paths through the comparator scan converge on the call to 0x61c4080
at 0x605f4bc: 0x605f425 (scan done), 0x605f456 (+0x30 <= 1), 0x605f4b1
or the fallthrough after 0x605f4b8 (vector fill) and 0x605f6d0 (short
fill). The multiply loop at 0x605f4f3 then stores the seed (0x605f51c or
0x605f5c5), +0x20 grows when below the height (0x605f530) and +0x30
takes the height (0x605f590). No chain length is compared.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from chain_histogram_snapshot_115 import (  # noqa: E402
    ChainNode,
    HashLinkListRep,
    Index38,
    ThreadSeed,
    rebuild_and_report,
)

COUNT, DIVISOR = 0xC, 0x4  # host constants at 0x605ff19 / 0x605ff21
STEP = 0x80000000 // DIVISOR


def compare(a, b):
    return (a > b) - (a < b)


def native_draw(seed):
    """Literal 0x605f4c9..0x605f5ca walk for count 12, step 2**29."""
    height = 1
    while True:
        product = seed * 0x41A7
        seed = (product & 0x7FFFFFFF) + (product >> 31)
        if seed & 0x80000000:
            seed -= 0x7FFFFFFF
        if seed >= STEP:
            return seed, height
        if height + 1 == COUNT:
            return seed, COUNT
        height += 1


def thread_seed(value):
    ts = ThreadSeed(b"\x00" * 8)
    ts.store(value)
    return ts


class SeedAdvanceTest(unittest.TestCase):
    def test_first_insert_advances_the_seed(self):
        # 1 -> 0x41a7 -> 0x10d63af1 -> 0x60b7acd9 >= 2**29 at height 3.
        ts = thread_seed(1)
        index = Index38(COUNT, DIVISOR, object(), object(), ts)
        index.insert(10, compare)
        self.assertEqual(ts.pointer(), 0x60B7ACD9)
        self.assertEqual((index.capacity, index.size_marker), (3, 3))

    def test_each_insert_draws_once(self):
        ts = thread_seed(1)
        index = Index38(COUNT, DIVISOR, object(), object(), ts)
        seed, tallest = 1, 1
        for key in range(64):
            with self.subTest(key=key):
                index.insert(key, compare)
                seed, height = native_draw(seed)
                tallest = max(tallest, height)
                self.assertEqual(ts.pointer(), seed)
                self.assertEqual(index.size_marker, height)
                self.assertEqual(index.capacity, tallest)

    def test_count_one_leaves_the_seed(self):
        # 0x605f4cf/0x605f4d3: cmp $0x1,%di; jbe skips the multiply loop.
        ts = thread_seed(1)
        index = Index38(1, DIVISOR, object(), object(), ts)
        index.insert(10, compare)
        self.assertEqual(ts.pointer(), 1)
        self.assertEqual((index.capacity, index.size_marker), (1, 1))

    def test_host_advances_once_per_entry(self):
        # The host calls the insert once per record (0x6060113).
        ts = thread_seed(1)
        rep = HashLinkListRep(
            buckets=[ChainNode(3), None, ChainNode(5, ChainNode(9))],
            key_obj=object(), logger=None, report_flag=0,
            size_source=lambda: 0x1000)
        rebuild_and_report(rep, object(), ts, compare)
        seed = 1
        for _ in range(3):
            seed, _height = native_draw(seed)
        self.assertEqual(ts.pointer(), seed)


if __name__ == "__main__":
    unittest.main()
