import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('refcount_increment_12a00_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.refcount_increment(-1)
 def test_ok(self):
  self.assertEqual(m.refcount_increment(0),1);self.assertEqual(m.refcount_increment(2**32-1),0)
if __name__=='__main__': unittest.main()
