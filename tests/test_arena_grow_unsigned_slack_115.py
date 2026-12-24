"""Unsigned map-slack test of the node #115 arena grow routine.

The auxiliary append path computes map_size - finish_index into r8
(0x605d13b) and branches with `cmp $0x1,%r8; jbe 0x605d1a0`
(0x605d13e/0x605d142). jbe is unsigned: a finish index past the
+0x870 map size wraps to a huge slack and falls through to the chunk
allocation at 0x605d144 without touching the map.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from arena_grow_115 import (  # noqa: E402
    ArenaGrow,
    Hooks,
    NODE_BYTES,
)

MAP = 0x100000
CHUNK = 0x200000
REGION = 0x7F0000000000
FRESH = 0x300000


class Harness:
    def __init__(self, map_size, finish_index, slots=8):
        self.news = []
        self.deletes = []
        self.unmaps = []
        nodes = [CHUNK + NODE_BYTES * i if i <= finish_index else 0
                 for i in range(slots)]
        first = nodes[finish_index]
        cur = first + NODE_BYTES - 16  # one free descriptor slot left
        self.arena = ArenaGrow(
            Hooks(lambda size, prot, flags: REGION,
                  lambda address, length: self.unmaps.append(address),
                  self.operator_new,
                  lambda address, size: self.deletes.append((address, size)),
                  lambda head: None),
            map_address=MAP, map_slots=nodes, map_size_field=map_size,
            start_node_index=finish_index, start_cur=cur,
            start_first=first, start_last=first + NODE_BYTES,
            finish_node_index=finish_index, finish_cur=cur,
            finish_first=first, finish_last=first + NODE_BYTES)

    def operator_new(self, nbytes):
        self.news.append(nbytes)
        return FRESH + 0x10000 * len(self.news)


class UnsignedSlackTest(unittest.TestCase):
    def assert_installed_in_place(self, h, map_size, finish_index):
        self.assertEqual(h.arena.grow(0x1000), REGION)
        self.assertEqual(h.news, [NODE_BYTES])
        self.assertEqual(h.deletes, [])
        self.assertEqual(h.unmaps, [])
        self.assertEqual(h.arena.map_address, MAP)
        self.assertEqual(h.arena.map_size, map_size)
        self.assertEqual(h.arena.finish_node, MAP + 8 * (finish_index + 1))
        self.assertEqual(h.arena.map_slots[finish_index + 1],
                         FRESH + 0x10000)
        self.assertEqual(h.arena.elements(), [(REGION, 0x1000)])

    def test_wrapped_slack_skips_the_map_growth(self):
        # 2 - 4 == 0xfffffffffffffffe: above 1 unsigned, below it signed.
        self.assert_installed_in_place(Harness(2, 4), 2, 4)

    def test_slack_minus_one_skips_the_map_growth(self):
        self.assert_installed_in_place(Harness(3, 4), 3, 4)

    def test_high_bit_map_size_is_not_negative(self):
        size = 1 << 63
        self.assert_installed_in_place(Harness(size, 4), size, 4)

    def test_slack_two_skips_the_map_growth(self):
        self.assert_installed_in_place(Harness(6, 4), 6, 4)

    def test_slack_zero_and_one_still_rework_the_map(self):
        for map_size in (4, 5):
            with self.subTest(map_size=map_size):
                h = Harness(map_size, 4)
                self.assertEqual(h.arena.grow(0x1000), REGION)
                # 2 * (0 + 2) < 5 recenters in place; 4 reallocates.
                if map_size == 5:
                    self.assertEqual(h.news, [NODE_BYTES])
                    self.assertEqual(h.arena.start_node, MAP + 8)
                else:
                    self.assertEqual(h.news, [(4 + 1) * 16, NODE_BYTES])
                    self.assertEqual(h.deletes, [(MAP, 4 * 8)])
                self.assertEqual(h.arena.elements(), [(REGION, 0x1000)])


if __name__ == "__main__":
    unittest.main()
