import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('stats_history_size_525d0_115')
class T(unittest.TestCase):
 def test_bad(self):
  h=m.History([m.Slice()])
  with self.assertRaises(ValueError): m.trim_history(h,-1)
  self.assertEqual(len(h.slices),1)
 def test_ok(self):
  h=m.History([m.Slice()]);m.trim_history(h,0);self.assertEqual(len(h.slices),0)
