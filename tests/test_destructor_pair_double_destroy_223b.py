import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('object_destructor_pair_115')
class T(unittest.TestCase):
 def test_bad(self):
  obj=m.Object(array='arr',member='mem'); ev=[]; calls=[]
  hook=lambda mem,e: calls.append(mem)
  m.destroy(obj,ev,hook)
  with self.assertRaises(ValueError): m.destroy(obj,ev,hook)
  self.assertEqual(calls,['mem'])
 def test_ok(self):
  obj=m.Object(array='arr',member='mem'); ev=[]
  m.deleting_destroy(obj,ev,lambda mem,e:None)
  self.assertTrue(obj.freed); self.assertTrue(obj.array_deleted)
