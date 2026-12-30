import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('hash_table_rehash_115')
def run():
 t=m.Table([None,None],2,m.Node(0x100));return m.rehash(t,4)
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("MASK64",0xFF),("HEAD",object())]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):run()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):self.assertEqual(run()["bucket_count"],4)

if __name__=='__main__':unittest.main()
