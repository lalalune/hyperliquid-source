import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('rb_insert_hint_4e260_115')
def build(left_key,right_key):
 t=m.Tree(); root=m.Node(10); left=m.Node(left_key); right=m.Node(right_key)
 root.left=left; root.right=right; left.parent=root; right.parent=root
 t.root=root; t.count=3; return t,root,left,right
class T(unittest.TestCase):
 def test_bad(self):
  t,root,left,right=build(20,5)
  with self.assertRaises(ValueError): m.get_insert_unique_pos(t,20)
 def test_ok(self):
  t,root,left,right=build(5,20)
  dup,parent=m.get_insert_unique_pos(t,7)
  self.assertIsNone(dup); self.assertIs(parent,left)
  dup,parent=m.get_insert_unique_pos(t,10)
  self.assertIs(dup,root); self.assertIsNone(parent)
