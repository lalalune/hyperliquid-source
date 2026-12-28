import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('chunked_array_teardown_triplet_5a200_115')
class T(unittest.TestCase):
 def test_bad(self):
  holder={'inner_count':1,'slots':[0x1000]}
  with self.assertRaises(ValueError):
   m.owner_sequence_teardown({0x5D5A2E0:holder,0x5D5A270:holder,0x5D5A200:{'inner_count':1,'slots':[]}})
 def test_ok(self):
  holders={r:{'inner_count':1,'slots':[0x1000]} for r in (0x5D5A200,0x5D5A270,0x5D5A2E0)}
  ops=m.owner_sequence_teardown(holders)
  self.assertEqual([op for op in ops if op[0]=='free_chunk'],
   [('free_chunk',0x200),('free_chunk',0x1F8),('free_chunk',0x200)])
