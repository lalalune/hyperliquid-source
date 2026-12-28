import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('twin_entry_sum_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.getter_b([{'f10':0,'e50':1<<64}])
  with self.assertRaises(ValueError): m.leaf_value(-62)
 def test_ok(self):
  self.assertEqual(m.getter_a([{'f10':1}]),63);self.assertEqual(m.getter_b([{'f10':0,'e50':7}]),7)
