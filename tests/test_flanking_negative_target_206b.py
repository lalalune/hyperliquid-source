import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('flanking_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  out=[9]
  with self.assertRaises(ValueError): m.delegating_getter({'field788':{'field28':1}},out,lambda s:-1)
  self.assertEqual(out,[9])
  with self.assertRaises(ValueError): m.virtual_getter(out,{'vptr':{'slot478':lambda o:256}})
  with self.assertRaises(ValueError): m.refresh_field_getter(out,{'field700':0,'field1440':1<<32},lambda a:None)
 def test_ok(self):
  out=[9];self.assertEqual(m.delegating_getter({'field788':{'field28':1}},out,lambda s:7),1);self.assertEqual(out,[7])
