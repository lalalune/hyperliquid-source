import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('rvalue_string_concat_5ab60_115')
class T(unittest.TestCase):
 def test_negative_capacity_refused(self):
  with self.assertRaises(ValueError): m.make_string(b'x'*20,capacity=-1,sso=False)
  with self.assertRaises(ValueError): m.capacity({'bytes':b'x'*20,'capacity':-1,'sso':False})
 def test_ok(self):
  s=m.make_string(b'x'*20,capacity=32,sso=False)
  self.assertEqual(m.capacity(s),32)
  self.assertEqual(m.capacity(m.make_string(b'hi')),15)
if __name__=='__main__': unittest.main()
