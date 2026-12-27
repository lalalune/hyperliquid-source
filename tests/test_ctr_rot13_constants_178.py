import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('ctr_rot13_provider_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("ROT13_GROUP_MAP",0x1234),("WRAPPER_SIZE",0x99),("VTABLE_ROT13",0x1234)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.build_rot13_wrapper()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  w,g=m.build_rot13_wrapper();self.assertEqual(w.size,0x38);self.assertEqual(g["map"],0x65052C0);self.assertEqual(w.cipher["block_size"],32)

if __name__=='__main__':unittest.main()
