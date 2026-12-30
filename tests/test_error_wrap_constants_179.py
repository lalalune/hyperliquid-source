import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('error_wrap_dispatch_50df400_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad,call in [("SIGN_BIT",0x10,lambda:m.discriminant(0x8000000000000005)),("DESCRIPTOR_THUNK",0x1234,lambda:m.build_descriptor(1,2)),("MASK64",0xFF,lambda:m.discriminant(0x100))]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  self.assertEqual(m.discriminant(0x8000000000000005),5);self.assertEqual(m.build_descriptor(1,2),(1,0x5616320,2,0x5C3F000))

if __name__=='__main__':unittest.main()
