import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('drain_driver_115')
class T(unittest.TestCase):
 def test_bad(self):
  outer={'inner':{'list':[1]},'agg':7,'nonempty':0}
  def agg(inner):
   outer['inner']={'list':[]}; return 99
  with self.assertRaises(ValueError): m.refresh(outer,agg)
  self.assertEqual((outer['agg'],outer['nonempty']),(7,0))
 def test_ok(self):
  outer={'inner':{'list':[1]},'agg':7,'nonempty':0}
  m.refresh(outer,lambda inner: 42)
  self.assertEqual((outer['agg'],outer['nonempty']),(42,1))
if __name__=='__main__': unittest.main()
