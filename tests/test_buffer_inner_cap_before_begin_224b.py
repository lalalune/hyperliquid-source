import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('buffer_inner_teardown_58ed0_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.buffer_inner_teardown({'buffer_begin':0x1000,'buffer_cap_end':0x800})
 def test_ok(self):
  self.assertEqual(m.buffer_inner_teardown({'buffer_begin':0x1000,'buffer_cap_end':0x1018}),
   [('free_buffer',0x18),('free_inner',0x18)])
  self.assertEqual(m.buffer_inner_teardown({'buffer_begin':None}),[('free_inner',0x18)])
