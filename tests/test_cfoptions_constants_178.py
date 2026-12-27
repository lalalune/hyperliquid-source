import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('cfoptions_groups_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("MUTABLE_MAP",0x1234),("SSO_LIMIT",99),("ELEMENT_SIZE",0x99)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.build_cfoptions_configurable()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  v=m.build_cfoptions_configurable();self.assertEqual(v.size,2);self.assertEqual(v.byte_size,0x60);self.assertEqual(v.groups[0].map_addr,0x6506B20);self.assertTrue(v.groups[0].heap_backed)

if __name__=='__main__':unittest.main()
