import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('list_scaled_pair_sum_115')
def one(pair):
 h=m.ListHeader(); h.first=m.ListNode(9,h); return m.list_scaled_pair_sum(h,lambda p,a,b: pair,0,0)
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): one((1<<64,0))
  with self.assertRaises(ValueError): one((0,-1))
 def test_ok(self):
  self.assertEqual(one((3,4)),(3,4))
  self.assertEqual(m.list_scaled_pair_sum(m.ListHeader(),lambda p,a,b:(1,1),0,0),(0,0))
if __name__=='__main__': unittest.main()
