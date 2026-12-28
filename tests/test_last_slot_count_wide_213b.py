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
  with self.assertRaises(ValueError): m.last_slot_scan((1<<32)+2,[(0,0),(0,16)],lambda i:0,lambda c:1)
  with self.assertRaises(ValueError): m.last_slot_scan(2,[(0,0),(0,0)],lambda i:1<<64,lambda c:1)
 def test_ok(self):
  result,events=m.last_slot_scan(2,[(0,0),(0,16)],lambda i:0,lambda c:1)
  self.assertEqual(result,2)
if __name__=='__main__': unittest.main()
