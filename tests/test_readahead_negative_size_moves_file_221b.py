import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path

def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('sequential_file_reader_new_readahead115')
class T(unittest.TestCase):
 def test_negative_refused_file_untouched(self):
  f=m.FakeFSSequentialFile("f1",4096)
  with self.assertRaises(ValueError): m.new_readahead_sequential_file(f,-1)
  self.assertEqual(f.ptr,"f1");self.assertEqual(f.calls,[])
 def test_controls(self):
  f=m.FakeFSSequentialFile("f2",4096);out=m.new_readahead_sequential_file(f,0)
  self.assertFalse(out["wrapped"]);self.assertIsNone(f.ptr)
  f=m.FakeFSSequentialFile("f3",512);out=m.new_readahead_sequential_file(f,8192)
  self.assertTrue(out["wrapped"])
