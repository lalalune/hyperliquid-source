import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
import types
for _n,_a in [("elf_index",{"sections":lambda d:[]}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m

m=load('node115_four_slot_copy')
def run():return m.model(4,[b"a"*32]*5)
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m._bytes_like;m._bytes_like=lambda v,n:b"z"*32
  try:
   with self.assertRaises(ValueError):run()
  finally:m._bytes_like=orig
  orig=m.SLOT;m.SLOT=0x1234
  try:
   with self.assertRaisesRegex(ValueError,"not pinned"):m.inspect(b"")
  finally:m.SLOT=orig
 def test_pinned_still_works(self):
  status,index,result=run();self.assertEqual((status,index,result[4]),(0,5,b"a"*32))

if __name__=='__main__':unittest.main()
