import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('predicate_drain_115')
class T(unittest.TestCase):
 def setup_state(self):
  payload={'refcount':1}; obj={'list2':[payload],'size':1}
  coll={'count':0,'inline':[],'vector':[]}; target=[100]
  return payload,obj,coll,target
 def test_bad(self):
  payload,obj,coll,target=self.setup_state()
  def agg(p):
   coll['inline']=[]; return 30
  with self.assertRaises(ValueError):
   m.drain(obj,coll,target,None,lambda o,a:1 if o['list2'] else 0,agg)
  self.assertEqual(obj['list2'],[payload]); self.assertEqual(obj['size'],1)
  self.assertEqual(coll['inline'],[]); self.assertEqual(coll['count'],0)
  self.assertEqual(target,[100])
 def test_ok(self):
  payload,obj,coll,target=self.setup_state()
  self.assertEqual(m.drain(obj,coll,target,None,lambda o,a:1 if o['list2'] else 0,lambda p:30),1)
  self.assertEqual(coll['inline'],[payload]); self.assertEqual(coll['count'],1)
  self.assertEqual(target,[70]); self.assertEqual(obj['size'],0)
