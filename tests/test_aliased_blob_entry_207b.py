import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('blob_file_report_115')
class T(unittest.TestCase):
 def test_bad(self):
  e={'f10':0,'e50':1}
  with self.assertRaises(ValueError): m.sums([e,e])
 def test_ok(self):
  e={'f10':0,'e50':1};self.assertEqual(m.sums([e,dict(e)]),(124,2))
if __name__=='__main__': unittest.main()
