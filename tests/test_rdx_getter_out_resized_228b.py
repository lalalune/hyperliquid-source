import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('rdx_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  out=[0]
  obj={"head_first":{"payload":7}}
  with self.assertRaises(ValueError):
   m.getter_d(None,out,obj,lambda o: out.clear())
 def test_ok(self):
  out=[0]
  obj={"head_first":{"payload":7}}
  self.assertEqual(m.getter_d(None,out,obj,lambda o: None),1)
  self.assertEqual(out,[7])
