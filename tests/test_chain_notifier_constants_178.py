import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('chain_dispatch_notifier_1bca30_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad,call in [("MAX_STRING",1<<70,lambda:m.append_checked(0,1<<65)),("MASK64",0xFF,lambda:m.append_checked(0x100,1))]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  self.assertEqual(m.append_checked(2,3),5)
  with self.assertRaises(ValueError):m.append_checked(0,m.MAX_STRING+1)
  self.assertTrue(m.build_message(b"tag"))

if __name__=='__main__':unittest.main()
