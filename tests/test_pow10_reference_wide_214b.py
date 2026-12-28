import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('pow10_scale_01110_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.pow10_scale((1<<64)+100000)
  with self.assertRaises(ValueError): m.pow10_scale(-1)
  with self.assertRaises(ValueError): m.divmod_10000(1<<64)
 def test_ok(self):
  self.assertEqual(m.pow10_scale(99999),1); self.assertEqual(m.pow10_scale(100000),10)
  self.assertEqual(m.divmod_10000(12345),(1,2345))
if __name__=='__main__': unittest.main()
