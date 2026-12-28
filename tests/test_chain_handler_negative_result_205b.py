import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('chain_walk_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  node={'slot_id':1,'handler':lambda n:-1,'next':None};out=[9]
  with self.assertRaises(ValueError): m.run_getter({'member788':{'head6b0':node}},0x70,out)
  self.assertEqual(out,[9])
 def test_ok(self):
  node={'slot_id':1,'handler':lambda n:7,'next':None};out=[9];self.assertEqual(m.run_getter({'member788':{'head6b0':node}},0x70,out),1);self.assertEqual(out,[7])
