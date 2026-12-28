import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('last_slot_scan_52bb0_115')
class T(unittest.TestCase):
 def test_bad(self):
  calls=[]
  with self.assertRaises(ValueError): m.last_slot_scan(3,{2:(0,0)},lambda i:(calls.append(i),0)[1],lambda c:1)
  self.assertEqual(calls,[])
 def test_ok(self):
  self.assertEqual(m.last_slot_scan(2,{1:(0,8)},lambda i:0,lambda c:1)[0],2)
if __name__=='__main__': unittest.main()
