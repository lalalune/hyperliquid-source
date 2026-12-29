import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('statistics_impl_ctor_115')
class T(unittest.TestCase):
 def test_bad_count_refused(self):
  for fn in (m.shard_record_addresses,m.destroy_order):
   with self.assertRaises(ValueError): fn(0x100000,-1)
   with self.assertRaises(ValueError): fn(0x100000,m.OVERFLOW_GUARD+1)
 def test_ok(self):
  self.assertEqual(len(m.shard_record_addresses(0x100000,1)),53)
  self.assertEqual(len(m.destroy_order(0x100000,2)),106)
  self.assertEqual(m.shard_record_addresses(0x100000,0),[])
if __name__=='__main__': unittest.main()
