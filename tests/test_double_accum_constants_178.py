import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('double_accumulation_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad,call in [("MASK64",0xFF,lambda:m.unsigned_to_double(0x100)),("MASK32",0xFF,lambda:m.helper({"flag":0,"count":5})),("TWO63",1,lambda:m.double_to_unsigned_bits(float(1<<63)))]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  self.assertEqual(m.unsigned_to_double(3),3.0);self.assertEqual(m.helper({"flag":0,"count":5}),3);self.assertEqual(m.double_to_unsigned_bits(float(1<<63)),1<<63)

if __name__=='__main__':unittest.main()
