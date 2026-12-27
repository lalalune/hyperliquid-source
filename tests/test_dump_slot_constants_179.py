import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('dump_slot_method_names_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad,call in [("INFO_LEVEL",9,lambda:m.helper_levelled(5,0)),("HEADER_LEVEL",9,lambda:m.helper_levelled(5,0)),("HOST_DUMP_MAX_CFS",99,lambda:m.host_dump_gate(50))]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  self.assertEqual(m.helper_levelled(5,0),("log_header",True));self.assertEqual(m.host_dump_gate(9),"dump");self.assertEqual(m.host_dump_gate(10),"skip")

if __name__=='__main__':unittest.main()
