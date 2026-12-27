import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import shared_handle_copy_115 as m

class T(unittest.TestCase):
    def test_pointer_wraps(self):
        holder = m.Holder((2**64 + 5, None), None, (7, None))
        self.assertEqual(m.copy_active_handle(holder), (5, None, None))
    def test_opaque_and_count_unchanged(self):
        ctrl = m.ControlBlock(0xFFFFFFFF)
        holder = m.Holder(("tok", ctrl), None, (7, None))
        pointer, control, form = m.copy_active_handle(holder, 0)
        self.assertEqual((pointer, control.count, form), ("tok", 0, "lock"))

if __name__ == "__main__":
    unittest.main()
