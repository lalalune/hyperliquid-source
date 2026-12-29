import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('span_count_predicate_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.loop_steps(1<<64,(1<<64)+0x180)
  with self.assertRaises(ValueError): m.span_count_predicate({0:1<<64,8:0,16:0})
 def test_ok(self):
  self.assertEqual(m.loop_steps(0,0x300),2);self.assertEqual(m.span_count_predicate({0:0,8:0,16:0}),1)
