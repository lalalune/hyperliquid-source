import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('field_accessors_115')
class T(unittest.TestCase):
 def test_bad(self):
  o={0x70:5}
  with self.assertRaises(ValueError): m.raise_field70(o,1<<32)
  self.assertEqual(o,{0x70:5})
  with self.assertRaises(ValueError): m.get_field18({0x18:-1})
 def test_ok(self):
  o={0x70:5,0x18:7};m.raise_field70(o,9);self.assertEqual((m.get_field70(o),m.get_field18(o)),(9,7))
