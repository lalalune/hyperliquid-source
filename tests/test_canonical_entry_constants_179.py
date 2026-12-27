import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('canonical_lea_sites_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("ENTRY_VTABLES",[0x1234]),("CANONICAL",0x1234),("CHAIN_LINK",0x99)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.entry_install(0,{},0,0x64CD9D0)
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  obj={};self.assertEqual(m.entry_install(0,obj,0,0x64CD9D0),0);self.assertEqual(obj["slot0"],0x64CD9D0)

if __name__=='__main__':unittest.main()
