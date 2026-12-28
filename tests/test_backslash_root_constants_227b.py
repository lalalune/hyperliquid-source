import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('backslash_root_prefix_141c3a0_115')
class T(unittest.TestCase):
 def test_bad(self):
  m.BACKSLASH=0x2F
  try:
   with self.assertRaises(ValueError): m.backslash_root_prefix(b'/x')
  finally:
   m.BACKSLASH=0x5C
 def test_ok(self):
  self.assertTrue(m.backslash_root_prefix(b'\\x'))
  self.assertTrue(m.backslash_root_prefix(b'C:\\x'))
  self.assertFalse(m.backslash_root_prefix(b'plain'))
