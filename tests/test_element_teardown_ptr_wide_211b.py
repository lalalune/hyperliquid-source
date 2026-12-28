import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('element_teardown_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.destroy_string({'ptr':0x1000+(1<<64),'cap':9,'cap_addr':0x1000})
  with self.assertRaises(ValueError):
   m.destroy_plain_vector({'begin':1<<64,'cap':0x2000})
 def test_ok(self):
  self.assertEqual(m.destroy_string({'ptr':0x2000,'cap':9,'cap_addr':0x1000}),(0x2000,10))
  self.assertIsNone(m.destroy_string({'ptr':0x1000,'cap':9,'cap_addr':0x1000}))
if __name__=='__main__': unittest.main()
