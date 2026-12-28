import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('snapshot_consumer_8360_115')
class T(unittest.TestCase):
 def test_bad(self):
  snap={'name':'x','capacity':100,'prev_value':0,'last_value':1000000,'counts':[0]*14,'values':[0]*14}
  orig=m.ROLE_NAMES;m.ROLE_NAMES=tuple(['dup']*14)
  try:
   with self.assertRaises(ValueError): m.build_map(snap,1000000)
  finally: m.ROLE_NAMES=orig
 def test_ok(self):
  snap={'name':'x','capacity':100,'prev_value':0,'last_value':1000000,'counts':[0]*14,'values':[0]*14}
  self.assertEqual(len(m.build_map(snap,1000000)),46)
if __name__=='__main__': unittest.main()
