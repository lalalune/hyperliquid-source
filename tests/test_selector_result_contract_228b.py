import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('selector_inversion_wrapper_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.selector_inversion_wrapper(1,lambda *a:2,link=0x1000,source=(1,2,3,4))
  with self.assertRaises(ValueError):
   m.selector_inversion_wrapper(1,lambda *a:0x100,link=0x1000,source=(1,2,3,4))
 def test_ok(self):
  self.assertEqual(m.selector_inversion_wrapper(1,lambda *a:0,link=0x1000,source=(1,2,3,4)),1)
  self.assertEqual(m.selector_inversion_wrapper(1,lambda *a:1,link=0x1000,source=(1,2,3,4)),0)
  self.assertEqual(m.selector_inversion_wrapper(0,None),1)
