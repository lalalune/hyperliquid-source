import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('scaled_pair_total_115')
class T(unittest.TestCase):
 def test_bad(self):
  a=m.Subobject(1,10);b=m.Subobject(None)
  with self.assertRaises(ValueError): m.scaled_total(a,b,100,1<<64,0,0)
  with self.assertRaises(ValueError): m.scaled_total(m.Subobject(1,-1),b,100,5,0,0)
 def test_ok(self):
  self.assertEqual(m.scaled_total(m.Subobject(1,10),m.Subobject(None),100,5,0,0),(100,5))
