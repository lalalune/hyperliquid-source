import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('insert_helper_5f90bb0_115')
class T(unittest.TestCase):
 def test_bad(self):
  st={'max_load_factor':1.0,'next_resize':0}
  with self.assertRaises(ValueError): m.need_rehash(st,1,1<<64,0)
  self.assertEqual(st['next_resize'],0)
 def test_ok(self):
  st={'max_load_factor':1.0,'next_resize':0}; grow,count=m.need_rehash(st,1,100,0)
  self.assertTrue(grow); self.assertGreater(count,1)
if __name__=='__main__': unittest.main()
