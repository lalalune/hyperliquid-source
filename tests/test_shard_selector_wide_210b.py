import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('shard_refresh_605e170_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.refresh(0x1000,2,1<<32,1)
  with self.assertRaises(ValueError): m.refresh(0x1000,2,-2,1)
 def test_ok(self):
  entry,tls,seed=m.refresh(0x1000,2,0,1)
  self.assertEqual(entry,0x1000)
  self.assertEqual(m.refresh(0x1000,2,-1,1)[2],m.park_miller_step(1))
if __name__=='__main__': unittest.main()
