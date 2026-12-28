import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('batch_lookup_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.probe_passes(0,1,[1],1<<32)
  with self.assertRaises(ValueError): m.batch_flag(256,0)
  with self.assertRaises(ValueError): m.driver_outcome(256,1)
  with self.assertRaises(ValueError): m.max_update(5,1<<64)
 def test_ok(self):
  self.assertTrue(m.probe_passes(0,1,[1],1))
  self.assertEqual(m.batch_flag(3,0),3); self.assertEqual(m.batch_flag(0,9),1)
  self.assertEqual(m.driver_outcome(1,0),'sweep'); self.assertEqual(m.driver_outcome(0,1),'status6'); self.assertEqual(m.driver_outcome(0,0),'next')
  self.assertEqual(m.max_update(5,9),9); self.assertEqual(m.max_update(9,5),9)
if __name__=='__main__': unittest.main()
