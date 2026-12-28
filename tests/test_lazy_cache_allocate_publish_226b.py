import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('lazy_cache_adapter_548a0_115')
class T(unittest.TestCase):
 def test_bad(self):
  out=m.Out('o'); slot=m.CacheSlot(); events=[]
  foreign=m.Record(1,b'x'*32,0)
  def allocate(size):
   slot.record=foreign; slot.present=1
  with self.assertRaises(ValueError):
   m.cache_ensure(out,slot,1,bytes(range(32)),[7],None,events,allocate=allocate)
  self.assertIs(slot.record,foreign)
 def test_ok(self):
  out=m.Out('o'); slot=m.CacheSlot(); events=[]; y=[7]
  m.cache_ensure(out,slot,1,bytes(range(32)),y,None,events)
  self.assertEqual(slot.record.blob,bytes(range(32)))
  self.assertEqual(slot.present,1); self.assertEqual(y,[0])
