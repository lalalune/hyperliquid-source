import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('decimal_index_group_count_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.decimal_index_group_count(5,[(1024,1000)],b"0")
 def test_ok(self):
  self.assertEqual(m.decimal_index_group_count(5,[(1000,1024)],b"0"),(True,"3"))
  self.assertEqual(m.decimal_index_group_count(5,[(1000,1000)],b"0"),(True,"0"))
