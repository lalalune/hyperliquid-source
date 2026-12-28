import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('logger_vtable_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.buffer_growth(16,1<<64)
  with self.assertRaises(ValueError): m.buffer_growth(1<<64,16)
 def test_ok(self):
  self.assertEqual(m.buffer_growth(16,100),128)
  self.assertEqual(m.buffer_growth(16,16),16)
