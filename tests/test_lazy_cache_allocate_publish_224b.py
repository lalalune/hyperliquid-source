import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('lazy_cache_adapter_548a0_115')
class T(unittest.TestCase):
 def test_bad(self):
  holder=m.Holder('g'); out=m.Out('o'); events=[]; notified=[]
  sentinel=object()
  def alloc(size):
   holder.cache.record=sentinel; holder.cache.present=1
  with self.assertRaises(ValueError):
   m.adapter(out,holder,b'A'*32,[5],lambda o,r:notified.append(r),events,allocate=alloc)
  self.assertIs(holder.cache.record,sentinel)
  self.assertEqual(notified,[])
 def test_ok(self):
  holder=m.Holder('g'); out=m.Out('o'); events=[]; notified=[]
  m.adapter(out,holder,b'A'*32,[5],lambda o,r:notified.append(r),events)
  self.assertEqual(holder.cache.present,1); self.assertEqual(len(notified),1)
  self.assertIs(notified[0],holder.cache.record)
