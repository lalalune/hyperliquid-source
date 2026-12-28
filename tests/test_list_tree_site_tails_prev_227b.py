import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('list_tree_copy_115')
def entry(prev,next_node,child=0):
 return {"w0":1,"tail":bytes(16),"prev":prev,"next":next_node,"child":child}
class T(unittest.TestCase):
 def test_bad(self):
  copies={0x10:entry(0x99,0x20),0x20:entry(0x77,0)}
  with self.assertRaises(ValueError): m.site_tails(copies,0x10)
 def test_ok(self):
  copies={0x10:entry(0x99,0x20),0x20:entry(0x10,0)}
  self.assertEqual(m.site_tails(copies,0x10),(0x20,0x10))
