import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('ttl_option_maps_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.lookup(m.EMPTY_MAP,123)
  with self.assertRaises(ValueError): m.lookup(0x1234,None)
 def test_ok(self):
  self.assertTrue(m.lookup(0x6509440,"ttl"))
  self.assertFalse(m.lookup(0x6509440,"user_filter"))
  self.assertFalse(m.lookup(m.EMPTY_MAP,"ttl"))
