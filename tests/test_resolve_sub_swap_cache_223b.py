import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('resolve_115')
class T(unittest.TestCase):
 def test_bad(self):
  obj={'sub':{'default':1}}
  def lookup(sub,i):
   obj['sub']={'default':99}; return 7
  with self.assertRaises(ValueError): m.resolve(obj,5,lookup)
  self.assertNotIn('slot_0x10',obj); self.assertNotIn('slot_0x38',obj)
 def test_ok(self):
  obj={'sub':{'default':3}}
  self.assertEqual(m.resolve(obj,5,lambda s,i:7),1)
  self.assertEqual((obj['slot_0x10'],obj['slot_0x38']),(7,7))
