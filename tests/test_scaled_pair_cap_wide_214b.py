import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('scaled_pair_total_115')
def run(a68,a70):
 return m.scaled_total(m.Subobject(1,5),m.Subobject(None),a68,a70,0,0)
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): run(100,1<<64)
  with self.assertRaises(ValueError): run((1<<64)+100,10)
 def test_ok(self):
  self.assertEqual(run(100,10),(50,5))
if __name__=='__main__': unittest.main()
