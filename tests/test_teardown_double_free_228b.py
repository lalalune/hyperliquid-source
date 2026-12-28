import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('teardown_558f0_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.teardown(None,None,0,"x","x",None)
  with self.assertRaises(ValueError):
   m.teardown("x",None,0,None,None,"x")
 def test_ok(self):
  self.assertEqual(m.teardown("r",None,0,"a","b","c"),
   [("release","r"),("cond_destroy",0),("delete_array","38"),
    ("delete_array","28"),("delete_array","18")])
