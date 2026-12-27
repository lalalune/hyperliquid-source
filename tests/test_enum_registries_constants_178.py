import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('enum_registries_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("HASH_THRESHOLD",0),("HASH_SEED",1),("FIELD_BYTES",{13:8})]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.parse(13,"kZSTD")
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  self.assertEqual(m.parse(13,"kZSTD"),7);self.assertEqual(m.serialize(13,7),"kZSTD");self.assertEqual(m.serialize(14,1),"kCompactionStopStyleTotalSize")

if __name__=='__main__':unittest.main()
