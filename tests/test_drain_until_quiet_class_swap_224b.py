import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('drain_until_quiet_51d10_115')
class T(unittest.TestCase):
 def test_bad(self):
  obj=m.DrainObject(pending_qword=5,pending_dword=0)
  class Fake(m.DrainObject):
   @property
   def pending_qword(self): return 0
   @property
   def pending_dword(self): return 0
  def worker(arg): obj.__class__=Fake
  with self.assertRaises((TypeError,ValueError)):
   m.drain_until_quiet(obj,worker)
 def test_ok(self):
  obj=m.DrainObject(pending_qword=5,pending_dword=0)
  def worker(arg): obj.pending_qword=0
  trace=m.drain_until_quiet(obj,worker)
  self.assertEqual(trace.calls,1)
