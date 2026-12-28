import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('record_loop_teardown_59510_115')
class T(unittest.TestCase):
 def test_bad(self):
  rec=[('short',)]*11
  with self.assertRaises(ValueError):
   m.record_loop_teardown({'records':[rec],'buffer_size':0x10})
 def test_ok(self):
  rec=[('short',)]*11
  ops=m.record_loop_teardown({'records':[rec],'buffer_size':m.RECORD_STRIDE})
  self.assertEqual(ops[-1],('free_buffer',m.RECORD_STRIDE)); self.assertEqual(len(ops),12)
