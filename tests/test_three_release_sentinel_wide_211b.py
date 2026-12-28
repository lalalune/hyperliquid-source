import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('three_release_55830_115')
class T(unittest.TestCase):
 def test_bad(self):
  ev=[]; r=m.RefCounted('x',(1<<32)+1,1)
  with self.assertRaises(ValueError): m.release(r,ev)
  self.assertEqual(ev,[])
  with self.assertRaises(ValueError):
   m.teardown({'+0x28':1<<64,'+0x18':None,'+0x08':None})
 def test_ok(self):
  ev=[]; r=m.RefCounted('x',1,1); m.release(r,ev)
  self.assertEqual(ev,[('destructor','x'),('deleter','x')])
  self.assertEqual((r.low,r.high),(0,0))
if __name__=='__main__': unittest.main()
