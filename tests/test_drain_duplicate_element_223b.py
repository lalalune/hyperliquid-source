import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
mod = load("drain_and_flush_52e60_115")
class T(unittest.TestCase):
    def test_distinct_elements(self):
        ops = mod.drain([[0x1000], [0x2000]], "A", 0x58)
        destroys = [o for o in ops if o[0] == "destroy"]
        self.assertEqual(len(destroys), 2)
    def test_duplicate_across_chunks_refused(self):
        with self.assertRaises(ValueError):
            mod.drain([[0x1000], [0x2000, 0x1000]], "A", 0x58)
    def test_null_repeats_allowed(self):
        ops = mod.drain([[None], [0]], "A", 0x58)
        self.assertEqual([o[0] for o in ops].count("skip_null"), 2)
if __name__ == "__main__": unittest.main()
