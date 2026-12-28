import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('stats_version_fetch_115')
class T(unittest.TestCase):
 def test_bad(self):
  key,st=m.select_key((1<<32)+1); self.assertIsNone(key); self.assertIsNotNone(st)
  with self.assertRaises(ValueError): m.Status(256)
 def test_ok(self):
  self.assertEqual(m.select_key(1)[0],m.FORMAT_VERSION_KEY); self.assertEqual(m.select_key(2)[0],m.COMPATIBLE_VERSION_KEY)
  self.assertIsNone(m.select_key(3)[0]); self.assertTrue(m.Status(0).is_ok()); self.assertFalse(m.Status(1).is_ok())
if __name__=='__main__': unittest.main()
