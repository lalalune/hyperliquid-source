import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('shard_allocate_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.entry_route(64,8,1<<64)
  with self.assertRaises(ValueError): m.shard_index(0b1010,256)
 def test_ok(self):
  self.assertEqual(m.entry_route(64,8,0),'tls'); self.assertEqual(m.entry_route(64,8,1),'global')
  self.assertEqual(m.shard_index(0b1010,2),2)
if __name__=='__main__': unittest.main()
