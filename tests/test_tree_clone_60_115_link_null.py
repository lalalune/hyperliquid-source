import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import tree_clone_60_115 as mod
class Run685(unittest.TestCase):
    def test_wide_zero_link_null_and_bool_refuses(self):
        self.assertIsNone(mod.clone_tree(mod.TreeNode(7), link=0).link)
        self.assertIsNone(
            mod.clone_tree(mod.TreeNode(7), link=1 << 64).link)
        for bad in (False, True):
            with self.assertRaises(ValueError):
                mod.clone_tree(mod.TreeNode(7), link=bad)
    def test_well_formed_control(self):
        sentinel = mod.TreeNode(99)
        self.assertIs(
            mod.clone_tree(mod.TreeNode(7), link=sentinel).link, sentinel)
        self.assertIsNone(mod.clone_tree(mod.TreeNode(7)).link)
if __name__ == "__main__":
    unittest.main()
