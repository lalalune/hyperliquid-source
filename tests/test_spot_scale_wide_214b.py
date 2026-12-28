import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('spot_scale_roundup_fc0_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(TypeError): m.round_to_scale(15,(1<<64)+10,1)
  with self.assertRaises(TypeError): m.reference(1<<32,0.0,1)
 def test_ok(self):
  self.assertEqual(m.round_to_scale(15,10,1),20); self.assertEqual(m.round_to_scale(15,10,0),10)
if __name__=='__main__': unittest.main()
