import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('three_release_55830_115')
class T(unittest.TestCase):
 def test_bad(self):
  ref=m.RefCounted('x',0,2); events=[]
  with self.assertRaises(ValueError): m.release(ref,events)
  self.assertEqual((ref.low,ref.high),(0,2)); self.assertEqual(events,[])
 def test_ok(self):
  ref=m.RefCounted('x',1,1); events=[]
  m.release(ref,events)
  self.assertEqual(events,[('destructor','x'),('deleter','x')])
  self.assertEqual((ref.low,ref.high),(0,0))
