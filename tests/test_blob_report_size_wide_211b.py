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
  with self.assertRaises(ValueError): m.sums([{'f10':(1<<64)+38,'e50':0}])
  with self.assertRaises(ValueError): m.sums([{'f10':0,'e50':(1<<64)+7}])
 def test_ok(self):
  self.assertEqual(m.sums([{'f10':38,'e50':7}]),(100,7))
  self.assertIn('Total size of blob files: 100',m.report([{'f10':38,'e50':7}]))
if __name__=='__main__': unittest.main()
