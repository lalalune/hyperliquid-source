import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('flag_drain_wait_115') if False else load('flag_drain_wait_51ab0_115')
class T(unittest.TestCase):
 def test_bad(self):
  box={}; swapped=[]; orig_lock=[]
  def teardown():
   box['dw'].trace=[]; box['dw'].on_lock_700=lambda: swapped.append(1)
  dw=m.DrainWait(on_teardown=teardown,on_lock_700=lambda: orig_lock.append(1))
  box['dw']=dw; trace=dw.trace
  dw.run(m.Holder(flag_drain=True,flag_wait=False))
  self.assertEqual([e[0] for e in trace],['entry_noop','unlock','teardown','lock'])
  self.assertEqual(orig_lock,[1]); self.assertEqual(swapped,[])
 def test_ok(self):
  dw=m.DrainWait(); dw.run(m.Holder(flag_drain=True,flag_wait=False))
  self.assertEqual([e[0] for e in dw.trace],['entry_noop','unlock','teardown','lock'])
