import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
mod = load("chunked_array_teardown_58fb0_115")
class T(unittest.TestCase):
    def test_distinct_slots(self):
        ops = mod.chunked_array_teardown({"slots": [0x1000, 0x2000], "inner_count": 3})
        self.assertEqual(ops, [("free_chunk", 0x200), ("free_chunk", 0x200), ("free_inner", 24)])
    def test_duplicate_slot_refused(self):
        with self.assertRaises(ValueError):
            mod.chunked_array_teardown({"slots": [0x1000, 0x2000, 0x1000], "inner_count": 3})
    def test_null_repeats_allowed(self):
        ops = mod.chunked_array_teardown({"slots": [0, None], "inner_count": 0})
        self.assertEqual(len(ops), 3)
if __name__ == "__main__": unittest.main()
