import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('recursive_teardown_115')
NODES={1:{'next':None,'child':2},2:{'next':None,'child':None}}
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.teardown((1<<64)+1,NODES)
  with self.assertRaises(ValueError): m.teardown(1<<64,NODES)
 def test_ok(self):
  self.assertEqual(m.teardown(1,NODES),[2,1])
  self.assertEqual(m.teardown(None,NODES),[])
if __name__=='__main__': unittest.main()
