import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('crc32c_extend_combine115')
class T(unittest.TestCase):
 def test_bad(self):
  m._OP_POWERS=[tuple([0]*32)]
  self.assertEqual(m.advance_raw_fast(0x12345678,8),
                   m.advance_raw(0x12345678,8))
 def test_ok(self):
  self.assertEqual(m.advance_raw_fast(0xdeadbeef,0),0xdeadbeef)
  self.assertEqual(m.combine(0x11111111,0x22222222,4),
                   m.combine_translit(0x11111111,0x22222222,4))
