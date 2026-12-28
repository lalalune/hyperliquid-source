import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('alloc_boundary_63650_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.alloc_boundary(0,0,1,16,8,lambda k,a:0x1001)
 def test_ok(self):
  out,calls=m.alloc_boundary(0,0,1,16,8,lambda k,a:0x1010)
  self.assertEqual(calls[0][0],m.ALIGNED_ALLOC)
  out2,calls2=m.alloc_boundary(0,0,0,8,1,lambda k,a:0)
  self.assertEqual(calls2,[])
