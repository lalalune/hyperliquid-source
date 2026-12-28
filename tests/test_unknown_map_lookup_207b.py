import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('composite_env_maps_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(KeyError): m.lookup(0x1234,'target')
 def test_ok(self):
  self.assertIsNone(m.lookup(0x6504C60,'nope'));self.assertEqual(m.lookup(0x6504C60,'target')['key'],'target')
if __name__=='__main__': unittest.main()
