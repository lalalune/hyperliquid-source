import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('fallback_lookup_52b60_115')
class T(unittest.TestCase):
 def test_bad(self):
  calls=[]
  with self.assertRaises(ValueError): m.fallback_lookup({'array_0xd10':[111],'default_0xd08':222},7,1<<64,lambda q,i: calls.append(i) or None)
  self.assertEqual(calls,[])
 def test_ok(self):
  obj={'array_0xd10':[111],'default_0xd08':222}
  self.assertEqual(m.fallback_lookup(obj,7,0,lambda q,i: None),111)
  self.assertEqual(m.fallback_lookup(obj,7,0,lambda q,i: 999),999)
if __name__=='__main__': unittest.main()
