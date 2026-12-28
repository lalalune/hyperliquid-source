import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('sorted_unique_clear_50470_115')
def obj(pairs):
 return {'flag':True,'pairs':pairs,'capacity_bytes':32,'buffer_present':True,'head':None,'head_args':(0,0),'chain':[]}
class T(unittest.TestCase):
 def test_bad(self):
  t={'disposed':[]}
  with self.assertRaises(ValueError): m.clear_container(obj([(-1,0),((1<<64)-1,0)]),t)
  self.assertEqual(t['disposed'],[])
 def test_ok(self):
  t={'disposed':[]}; m.clear_container(obj([(2,0),(1,0),(2,0)]),t)
  self.assertEqual(t['disposed'],[(1,0),(2,0)])
if __name__=='__main__': unittest.main()
