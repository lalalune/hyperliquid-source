import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('single_list_sums_115')
class T(unittest.TestCase):
 def test_bad(self):
  h=m.Header();m.link(h,[m.Node({'a70':-1,'a78':0})])
  with self.assertRaises(ValueError): m.sum_a70(h)
  h2=m.Header();m.link(h2,[m.Node({'a70':0,'a78':1<<64})])
  with self.assertRaises(ValueError): m.sum_a78(h2)
 def test_ok(self):
  h=m.Header();m.link(h,[m.Node({'a70':5,'a78':6})]);self.assertEqual((m.sum_a70(h),m.sum_a78(h)),(5,6))
