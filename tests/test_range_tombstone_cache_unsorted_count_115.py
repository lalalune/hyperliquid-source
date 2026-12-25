"""Unsorted-list count regression for tools/range_tombstone_cache_115.py.

Cache ctor 0x5f37410: the first walk bumps cache+0xd8 at 0x5f37a40
only for entries that pass the order check. An out-of-order key
leaves for 0x5f37655, which zeroes +0xe0 (0x5f376c3) and re-sums it
over the whole list (0x5f376fb) without touching +0xd8. Run:
    python3 tests/test_range_tombstone_cache_unsorted_count_115.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from range_tombstone_cache_115 import Owner, TombstoneCache


def ikey(user, trailer):
    return user + trailer.to_bytes(8, "little")


class UnsortedCountTest(unittest.TestCase):
    def check(self, entries, count, total):
        cache = TombstoneCache(entries)
        self.assertEqual((cache.count_d8, cache.total_size_e0),
                         (count, total))

    def test_count_stops_at_first_out_of_order_key(self):
        self.check([("b", 4), ("a", 6)], 1, 10)
        self.check([("a", 1), ("c", 2), ("b", 4), ("d", 8)], 2, 15)

    def test_equal_user_keys_need_descending_trailers(self):
        self.check([(ikey(b"k", 5), 1), (ikey(b"k", 9), 2)], 1, 3)
        self.check([(ikey(b"k", 9), 1), (ikey(b"k", 5), 2)], 2, 3)
        self.check([(ikey(b"k", 5), 1), (ikey(b"k", 5), 2)], 2, 3)

    def test_trailer_is_not_part_of_the_user_key(self):
        # Whole-key byte order would put b"a" + 0xff.. after b"ab" + 0..
        self.check([(ikey(b"a", (1 << 64) - 1), 1), (ikey(b"ab", 0), 2)],
                   2, 3)
        # Little-endian trailer: 0x0100 > 0x00ff although its first
        # byte is smaller.
        self.check([(ikey(b"k", 0x100), 1), (ikey(b"k", 0xFF), 2)], 2, 3)

    def test_sorted_controls_unchanged(self):
        self.check([], 0, 0)
        self.check([("a", 7)], 1, 7)
        self.check([("k1", 10), ("k2", 20), ("k3", 5)], 3, 35)
        self.check([("k", 1), ("k", 2)], 2, 3)

    def test_host_lazy_build_installs_the_native_count(self):
        it, trace = Owner(0, 1).new_range_tombstone_iterator_internal(
            [("b", 4), ("a", 6)], 1, False, {"plus8": 1}, None, 0,
            1, 1 << 24, b"\x00" * 8)
        self.assertIn("build_cache", trace)
        self.assertEqual(it["cache"].count_d8, 1)
        self.assertEqual(it["cache"].total_size_e0, 10)


if __name__ == "__main__":
    unittest.main()
