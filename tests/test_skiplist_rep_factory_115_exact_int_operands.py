import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import skiplist_rep_factory_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.huge_align(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.shard_bits(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.arena_block_size(value)

    def test_well_formed_preserved(self):
        self.assertEqual(m.huge_align(0), 0x1000)
        self.assertEqual(m.huge_align((1 << 64) + 0x2001), 0x2010)
        self.assertEqual(m.shard_bits(8), 3)
        self.assertEqual(m.shard_bits(9), 4)
        self.assertEqual(m.shard_bits(-1), 3)
        self.assertEqual(m.arena_block_size(0x40), 8)
        self.assertEqual(m.arena_block_size(-1), m.ARENA_BLOCK_CAP)


if __name__ == "__main__":
    unittest.main()
