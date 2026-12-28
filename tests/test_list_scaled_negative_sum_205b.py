import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('list_scaled_pair_sum_115')
class T(unittest.TestCase):
 def test_bad(self):
  h=m.ListHeader();n=m.ListNode(0,h);h.first=n
  with self.assertRaises(ValueError): m.list_scaled_pair_sum(h,lambda *a:(-1,0),0,0)
  with self.assertRaises(ValueError): m.list_scaled_pair_sum(h,lambda *a:(0,1<<64),0,0)
 def test_ok(self):
  h=m.ListHeader();n=m.ListNode(0,h);h.first=n;self.assertEqual(m.list_scaled_pair_sum(h,lambda *a:(3,4),0,0),(3,4))
