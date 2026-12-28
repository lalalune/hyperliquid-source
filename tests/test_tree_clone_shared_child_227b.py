import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('tree_clone_60_115')
class T(unittest.TestCase):
 def test_bad(self):
  shared=m.TreeNode(9); a=m.TreeNode(1); b=m.TreeNode(2)
  a.child=shared; b.child=shared; a.next=b
  with self.assertRaises(ValueError): m.clone_tree(a)
 def test_ok(self):
  a=m.TreeNode(1); b=m.TreeNode(2)
  a.child=m.TreeNode(9); b.child=m.TreeNode(8); a.next=b
  self.assertEqual(m.node_count(m.clone_tree(a)),4)
