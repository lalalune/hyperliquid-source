import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('entry_count_field_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.count_getter({'sub30':{'begin':-16,'end':0}})
  with self.assertRaises(ValueError): m.field_770_getter({'f770':-1})
  with self.assertRaises(ValueError): m.guarded_field_getter({'ptr':1<<64,'sentinel':0})
 def test_ok(self):
  self.assertEqual(m.count_getter({'sub30':{'begin':0x1000,'end':0x1050}}),(1,5));self.assertEqual(m.signed_field_getter({'f1438':0xFFFFFFFF}),(1,-1))
