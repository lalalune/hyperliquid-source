import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('plain_field_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  out=[9]
  with self.assertRaises(ValueError): m.getter_f({'field788':{'field928':-1}},out)
  self.assertEqual(out,[9])
  with self.assertRaises(ValueError): m.getter_a({'field788':{'field30':{'fieldb30':1<<32}}},out)
 def test_ok(self):
  out=[9];self.assertEqual(m.getter_f({'field788':{'field928':7}},out),1);self.assertEqual(out,[7])
  self.assertEqual(m.getter_a({'field788':{'field30':{'fieldb30':0xFFFFFFFF}}},out),1);self.assertEqual(out,[-1])
