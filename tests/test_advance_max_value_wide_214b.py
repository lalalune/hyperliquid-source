import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('advance_max_raise_115')
class T(unittest.TestCase):
 def test_bad(self):
  o={0xE0:5}
  with self.assertRaises(ValueError): m.max_store(o,1<<64)
  self.assertEqual(o[0xE0],5)
  with self.assertRaises(ValueError): m.advance_past({0xD8:5},-1)
 def test_ok(self):
  o={0xE0:5}; m.max_store(o,7); self.assertEqual(o[0xE0],7)
  o={0xD8:5}; m.advance_past(o,5); self.assertEqual(o[0xD8],6)
if __name__=='__main__': unittest.main()
