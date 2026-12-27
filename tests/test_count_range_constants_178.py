import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('count_range_destroy_115')
def obj():return {"count":0,"counted_base_present":False,"counted_elements":[],"range_begin_present":False,"range_elements":[]}
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("NODE_SIZE",0x99),("TREE_OFFSETS",(0,)),("MASK64",0xFF)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.destroy_counted_and_range(obj())
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):self.assertEqual(m.destroy_counted_and_range(obj()),[])

if __name__=='__main__':unittest.main()
