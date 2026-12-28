import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
mod = load("three_buffer_teardown_55870_115")
class T(unittest.TestCase):
    def test_distinct(self):
        frees = mod.teardown((0x1000, 0x1010), (None, 0), (0x2000, 0x2008), 0x3000)
        self.assertEqual(frees[-1], ("release", 0x3000)); self.assertEqual(len(frees), 3)
    def test_ref_alias_refused(self):
        with self.assertRaises(ValueError):
            mod.teardown((0x1000, 0x1010), (None, 0), (None, 0), 0x1000)
    def test_duplicate_buffer_refused(self):
        with self.assertRaises(ValueError):
            mod.teardown((0x1000, 0x1010), (0x1000, 0x1008), (None, 0), None)
if __name__ == "__main__": unittest.main()
