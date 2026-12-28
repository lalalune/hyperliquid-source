import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('qword_insert_grow_115')
class T(unittest.TestCase):
 def test_bad(self):
  shared=[1]; groups=[shared,shared]; caps=[4,4]; refs={}
  with self.assertRaises(ValueError):
   m.append_group_element(groups,caps,0,9,refs)
  self.assertEqual(shared,[1]); self.assertEqual(refs,{})
 def test_ok(self):
  groups=[[1],[2]]; caps=[4,4]; refs={}
  self.assertEqual(m.append_group_element(groups,caps,0,9,refs),("inplace",4))
  self.assertEqual(groups,[[1,9],[2]]); self.assertEqual(refs,{9:1})
