import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('counter_refresh_50030_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.refresh(10,256,0,0,0,0,5)
  with self.assertRaises(ValueError): m.refresh(10,1,0,0,0,0,-1)
  with self.assertRaises(ValueError): m.refresh(10,1,0,0,0,0,5,slot98=m.KNOWN_PRODUCER+(1<<64))
 def test_ok(self):
  self.assertEqual(m.refresh(10,0,0,0,0,0,5)[0],15);self.assertEqual(m.refresh(10,1,0,0,0,0,5)[0],5)
