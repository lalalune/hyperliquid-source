import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('cfoptions_groups_115')
class T(unittest.TestCase):
 def test_bad(self):
  v=m.GroupVector();v.register('a',0,0,0)
  with self.assertRaises(ValueError): v.register('a',0,0,0)
  self.assertEqual(v.size,1)
 def test_ok(self):
  v=m.GroupVector();v.register('a',0,0,0);v.register('b',0,0,0);self.assertEqual(v.size,2)
if __name__=='__main__': unittest.main()
