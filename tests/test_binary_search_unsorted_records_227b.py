import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('binary_search_membership_5ad20_115')
class T(unittest.TestCase):
 def test_bad(self):
  records=[(b'b',1),(b'a',1)]
  with self.assertRaises(ValueError): m.present(records,(b'a',1))
 def test_ok(self):
  records=[(b'a',1),(b'b',1)]
  self.assertTrue(m.present(records,(b'a',1)))
  self.assertFalse(m.present(records,(b'c',1)))
