import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('aggregate_sum_getter_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.aggregate_sum({'count':(1<<32)+1,'groups':[[1],[2]]})
  with self.assertRaises(ValueError): m.aggregate_sum({'count':1,'groups':[[1<<64]]})
 def test_ok(self):
  self.assertEqual(m.aggregate_sum({'count':2,'groups':[[1],[2]]}),3)
  self.assertEqual(m.aggregate_sum({'count':-1,'groups':[[1]]}),0)
if __name__=='__main__': unittest.main()
