import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('node115_ring_offset')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.model(0,0,1)
  with self.assertRaises(ValueError): m.model(4,4,1)
 def test_ok(self):
  self.assertEqual(m.model(4,3,2),(0,1))
  self.assertEqual(m.model(4,0,0),(1,0))
