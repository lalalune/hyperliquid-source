import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
mod = load("node_list_teardown_5a940_115")
class T(unittest.TestCase):
    def test_distinct_nodes(self):
        ops = mod.destroy_holder([{"n": 1}, {"n": 2}], "heap", 2)
        self.assertEqual([o[0] for o in ops].count("free_node"), 2)
    def test_same_node_object_refused(self):
        node = {"n": 1}
        with self.assertRaises(ValueError):
            mod.destroy_holder([node, node], "heap", 2)
    def test_duplicate_id_refused(self):
        with self.assertRaises(ValueError):
            mod.destroy_holder([0x1000, 0x2000, 0x1000], "inline", 0)
if __name__ == "__main__": unittest.main()
