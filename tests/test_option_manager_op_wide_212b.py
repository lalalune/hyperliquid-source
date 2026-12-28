import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('optiontypeinfo_slicetransform_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.manager(1<<32)
  with self.assertRaises(ValueError): m.manager((1<<32)+1,123)
 def test_ok(self):
  self.assertEqual(m.manager(0),(m.TYPEINFO,0)); self.assertEqual(m.manager(1,123),(123,0)); self.assertEqual(m.manager(2),(None,0))
if __name__=='__main__': unittest.main()
