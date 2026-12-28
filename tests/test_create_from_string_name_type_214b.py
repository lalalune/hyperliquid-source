import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('create_from_string115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(TypeError): m.copy_string('leveldb.BytewiseComparator')
  with self.assertRaises(TypeError): m.match_name('bytewise',bytearray(b'leveldb.BytewiseComparator'))
 def test_ok(self):
  self.assertTrue(m.match_name('bytewise',b'leveldb.BytewiseComparator'))
  self.assertFalse(m.match_name('bytewise',b'leveldb.BytewiseComparatox'))
  self.assertEqual(m.copy_string(b'abc'),('sso',b'abc',False))
if __name__=='__main__': unittest.main()
