import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('composite_env_maps_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.option_type(0x1234)
  with self.assertRaises(ValueError): m.verification(0x1234)
 def test_ok(self):
  self.assertEqual(m.option_type(0x6504C60),26)
  self.assertEqual(m.verification(0x6504C60),1)
  self.assertIsNone(m.lookup(0x1234,'target'))
