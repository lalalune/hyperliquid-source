import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('stats_level_byte_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.level_name(261)
  with self.assertRaises(ValueError): m.record_hist_allowed(258)
  with self.assertRaises(ValueError): m.record_tick_allowed(3,1<<32)
 def test_ok(self):
  self.assertEqual(m.level_name(5),'kAll'); self.assertTrue(m.record_tick_allowed(3,0)); self.assertFalse(m.record_hist_allowed(1))
if __name__=='__main__': unittest.main()
