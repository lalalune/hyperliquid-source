import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('shared_release_52490_115')
class T(unittest.TestCase):
 def test_bad(self):
  ev=[]
  with self.assertRaises(ValueError): m.release(m.Cell((1<<32)+2,1),ev)
  self.assertEqual(ev,[])
  with self.assertRaises(ValueError): m.release(m.Cell(0,(1<<64)+1),[])
 def test_ok(self):
  ev=[]; self.assertEqual(m.release(m.Cell(2,1),ev),'noop'); self.assertEqual(ev,[('noop',)])
  ev=[]; c=m.Cell(0,1); self.assertEqual(m.release(c,ev),'returned')
  self.assertEqual(c.refcount,0); self.assertIn(('dec',0),ev)
if __name__=='__main__': unittest.main()
