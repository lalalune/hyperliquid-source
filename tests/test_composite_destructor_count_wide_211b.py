import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('composite_destructor_50de0_115')
def obj(count):
 el=m.Element('e0',('heap','buf0',9),())
 return m.CompositeObject('o',elem_first=[el],elem_first_count=count)
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.destroy_composite(obj(1<<64))
 def test_ok(self):
  ev=m.destroy_composite(obj(1))
  self.assertIn(('delete_string','buf0',10),ev)
  self.assertIn(('reset_elem_count',0),ev)
if __name__=='__main__': unittest.main()
