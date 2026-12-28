import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('minmax_scan_52380_115')
class T(unittest.TestCase):
 def test_bad(self):
  nodes={0:{'next':1},1:{'next':0,'a':(1<<64)-1,'b':0,'flag':0}}
  self.assertEqual(m.scan_list(nodes,0),((1<<64)-1,(1<<64)-1))
 def test_ok(self):
  self.assertIsNone(m.scan_list({0:{'next':0}},0))
  nodes={0:{'next':1},1:{'next':0,'a':5,'b':9,'flag':0}}
  self.assertEqual(m.scan_list(nodes,0),(9,9))
if __name__=='__main__': unittest.main()
