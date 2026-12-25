"""0x605f340 keeps every key in one comparator-ordered list.

The key is only passed to the comparator (0x605f36c, 0x605f3a0,
0x605f3ee) and stored in the new node (0x605f547/0x605f552). The
0x41a7 multiply at 0x605f4f3 takes the thread seed loaded at 0x605f4d5,
not the key. The full search starts at the single head at +0x18
(0x605f3b6, 0x605f440) and steps right while the comparator is negative
(0x605f410 -> 0x605f5a8). The shortcut at 0x605f450 reuses the saved
predecessors in the same list. The splice loop 0x605f560..0x605f587 always
runs for level 0, since the height at r12d is at least 1.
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


def compare(a, b):
    return (a > b) - (a < b)


def new_index():
    return Index38(0xC, 0x4, object(), object(), ThreadSeed(bytes(8)))


class SingleList(unittest.TestCase):
    def test_all_keys_share_one_sorted_list(self):
        index = new_index()
        for key in (10, 5, 20, 7, 30, 1):
            index.insert(key, compare)
        self.assertEqual(list(index.chains.values()),
                         [[1, 5, 7, 10, 20, 30]])

    def test_comparator_sees_keys_a_hash_would_separate(self):
        # 5 and 10 fell into different key * 0x41a7 buckets, so the
        # comparator was never called for the second insert.
        index = new_index()
        calls = []

        def spy(listed, key):
            calls.append((listed, key))
            return compare(listed, key)

        index.insert(10, spy)
        self.assertEqual(calls, [])  # empty list: 0x605f366, 0x605f38e
        index.insert(5, spy)
        self.assertIn((10, 5), calls)

    def test_key_is_opaque_to_the_insert(self):
        # The binary holds key pointers; only the comparator reads them.
        index = new_index()
        for key in (b"m", b"a", b"z"):
            index.insert(key, compare)
        self.assertEqual(list(index.chains.values()), [[b"a", b"m", b"z"]])

    def test_host_merges_all_buckets_into_one_ordered_list(self):
        # 0x605feb0 passes the same index (r12) to every insert, at
        # 0x6060113 and 0x606015a.
        first = ChainNode(30, ChainNode(10, ChainNode(20)))
        rep = HashLinkListRep([first, None, ChainNode(7)], object(), None,
                              1, lambda: 0x2000)
        iterator, hist, _ = rebuild_and_report(
            rep, object(), ThreadSeed(bytes(8)), compare)
        self.assertEqual(list(iterator["index"].chains.values()),
                         [[7, 10, 20, 30]])
        self.assertEqual((hist.count, hist.max), (3, 3))


if __name__ == "__main__":
    unittest.main()
