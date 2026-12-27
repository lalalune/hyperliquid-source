import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

import tempfile,types
from pathlib import Path
for name,attrs in [("elf_index",{"sections":lambda d:[]}),("fde_extents",{"fde_extents":lambda d:(None,[],None)})]:
 mod=types.ModuleType(name)
 for k,v in attrs.items():setattr(mod,k,v)
 sys.modules[name]=mod
m=load('link_staking_action_decode_115')
class FakeJson:
 @staticmethod
 def dumps(*a,**k):return "foreign"
class T(unittest.TestCase):
 def test_rebound_refused(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);binary=root/"bin";binary.write_bytes(b"x")
   orig=m.parse;m.parse=lambda b:({"foreign":1},[])
   try:
    with self.assertRaises(ValueError):m.generate(binary,root/"out")
    self.assertFalse((root/"out").exists())
   finally:m.parse=orig
   orig=m.json;m.json=FakeJson
   try:
    with self.assertRaises(ValueError):m.generate(binary,root/"out2")
   finally:m.json=orig
 def test_pinned_still_works(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);binary=root/"bin";binary.write_bytes(b"x")
   with self.assertRaisesRegex(ValueError,"wrong node"):m.generate(binary,root/"out")

if __name__=='__main__':unittest.main()
