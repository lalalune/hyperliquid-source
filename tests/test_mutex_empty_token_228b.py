import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('mutex_wrappers_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.lock("",0)
  with self.assertRaises(ValueError): m.unlock("",0)
 def test_ok(self):
  self.assertEqual(m.lock("mutex-a",0),("ok",[]))
  self.assertEqual(m.lock(0x1000,16),("ok",[]))
  self.assertEqual(m.lock("mutex-a",1,"boom")[0],"fatal")
