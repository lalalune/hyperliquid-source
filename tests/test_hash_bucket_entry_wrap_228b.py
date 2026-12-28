import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('hash_bucket_projection_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.entry_address((1<<64)-28,(1<<64)-1,112)
 def test_ok(self):
  self.assertEqual(m.entry_address(0x1000,(1<<64)-1,112),0x1000+56)
  self.assertEqual(m.entry_address(0x1000,0,112),0x1000)
