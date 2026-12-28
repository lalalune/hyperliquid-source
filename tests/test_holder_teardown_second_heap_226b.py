import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('holder_teardown_511b0_115')
def holder():
 inline=[{'ptr':i*0x100+0x10,'field10':0,'addr':i*0x100,'target_pairs':[]}
         for i in range(8)]
 record={'inline_items':inline,
  'heap_items':[{'ptr':0x1000,'field10':3,'addr':0,'target_pairs':[]}],
  'inline_count':8,'ptrs_inline':[None]*8,'ptrs_heap':[],'ptr_count':0}
 return {'records':[record],'phase2_inline':[None]*8,'phase2_heap':[],
  'phase2_count':0,'phase3_inline':[None]*8,'phase3_heap':[],
  'phase3_count':0,'tail_scalar':None}
class T(unittest.TestCase):
 def test_bad(self):
  h=holder(); first=m.teardown_holder(h)
  self.assertIn(('delete',0x1000,4),first)
  second=m.teardown_holder(h)
  self.assertNotIn(('delete',0x1000,4),second)
 def test_ok(self):
  h=holder(); events=m.teardown_holder(h)
  self.assertEqual(events.count(('delete',0x1000,4)),1)
