import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('deaccum_leaf_115')
class T(unittest.TestCase):
 def test_bad(self):
  b={'fb0':10,'fb8':10,'fc0':10}
  with self.assertRaises(ValueError): m.deaccumulate(b,{'b5':257,'80':1,'88':2})
  with self.assertRaises(ValueError): m.deaccumulate(b,{'b5':1,'80':1<<64,'88':2})
  self.assertEqual(b,{'fb0':10,'fb8':10,'fc0':10})
 def test_ok(self):
  b={'fb0':10,'fb8':10,'fc0':10};self.assertTrue(m.deaccumulate(b,{'b5':1,'80':1,'88':2}));self.assertEqual(b,{'fb0':11,'fb8':8,'fc0':9})
