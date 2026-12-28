import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('two_list_aggregate_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.aggregate([m.Payload(0,0,-1)],[])
  with self.assertRaises(ValueError): m.threshold_check((1<<64)+5,0,0,0,0,0)
  with self.assertRaises(ValueError): m.refresh(-1,False)
 def test_ok(self):
  self.assertEqual(m.aggregate([m.Payload(1,2,3)],[]),6);self.assertTrue(m.threshold_check(5,0,0,0,3,3))
