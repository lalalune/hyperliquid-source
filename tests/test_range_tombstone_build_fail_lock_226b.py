import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('range_tombstone_cache_115')
def call(owner):
 return owner.new_range_tombstone_iterator_internal(
  [(b'a',1)],0,0,{'plus8':7},None,0,1,0,b'12345678')
class T(unittest.TestCase):
 def test_bad(self):
  owner=m.Owner(0,1)
  def boom(): raise RuntimeError('boom')
  owner.fields['vtable_slot_90']=boom
  with self.assertRaises(RuntimeError): call(owner)
  obj,ctrl=owner.slots[0]
  self.assertFalse(obj.mutex_locked); self.assertEqual(ctrl.use,1)
  self.assertFalse(obj.ready)
 def test_ok(self):
  owner=m.Owner(0,1)
  it,trace=call(owner)
  obj,ctrl=owner.slots[0]
  self.assertIsNotNone(it['cache']); self.assertTrue(obj.ready)
  self.assertFalse(obj.mutex_locked); self.assertEqual(ctrl.use,2)
