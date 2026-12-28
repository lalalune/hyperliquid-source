import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('destructor_chain_519d0_115')
class T(unittest.TestCase):
 def test_bad(self):
  o=m.CompositeObject(first_chunk=['a'],first_count=(1<<64)+1)
  with self.assertRaises(ValueError): m.destroy_chain(o)
  o2=m.CompositeObject(second_begin='buf',second_end='buf',second_cap_size=(1<<64)+8)
  with self.assertRaises(ValueError): m.destroy_chain(o2)
 def test_ok(self):
  o=m.CompositeObject(first_chunk=['a'],first_count=1)
  ev=m.destroy_chain(o)
  self.assertIn(('destroy','a'),ev); self.assertEqual(o.first_count,0)
if __name__=='__main__': unittest.main()
