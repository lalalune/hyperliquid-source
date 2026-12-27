import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import skiplist_rep_factory_115 as m

class T(unittest.TestCase):
    def test_canonical_slot_wraps(self):
        self.assertEqual(m.owner_dispatch(m.CANONICAL_SLOT20 + 2**64, None), "slot19")
        self.assertEqual(m.owner_dispatch(m.CANONICAL_SLOT20 + 8, None), "slot20")
    def test_round_up_to_wraps(self):
        self.assertEqual(m.round_up_to(2**64 - 1, 4096), 0)
        self.assertEqual(m.round_up_to(4097, 4096), 8192)

if __name__ == "__main__":
    unittest.main()
