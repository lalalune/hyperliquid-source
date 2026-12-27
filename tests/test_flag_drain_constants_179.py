import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('flag_drain_wait_51ab0_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("LOCK_SLOT",0x99),("TEARDOWN_ARG",0x99),("MUTEX_OFFSET",0x99)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.DrainWait().run(m.Holder())
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  d=m.DrainWait();self.assertIsNone(d.run(m.Holder()));self.assertEqual(d.trace,[("entry_noop",0x700)])

if __name__=='__main__':unittest.main()
