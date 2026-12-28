import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('introsort_loop_4a3f0_115')
class T(unittest.TestCase):
 def test_bad(self):
  pairs=[(2,0),(1,0)]
  with self.assertRaises(ValueError): m.partition(pairs,0,2)
  self.assertEqual(pairs,[(2,0),(1,0)])
 def test_ok(self):
  pairs=[(2,0),(1,0),(3,0)]
  cut=m.partition(pairs,0,3)
  self.assertTrue(all(p<=(2,0) for p in pairs[:cut]))
  self.assertTrue(all(p>=(2,0) for p in pairs[cut:]))
