import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('predicate_gate_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.flag_compare({'flag':256,'value':5,'threshold':99})
  with self.assertRaises(ValueError): m.flag_compare({'flag':1,'value':(1<<32)+5,'threshold':0})
  with self.assertRaises(ValueError): m.gate({'link_value':1<<64,'value':0,'flag':0,'threshold':0})
 def test_ok(self):
  self.assertEqual(m.flag_compare({'flag':3,'value':5,'threshold':99}),3);self.assertEqual(m.flag_compare({'flag':0,'value':5,'threshold':9}),0)
