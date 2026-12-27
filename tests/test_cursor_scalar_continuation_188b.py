import importlib,importlib.util,os,sys,types
from pathlib import Path
class _TE(Exception):pass
class _Stub(types.ModuleType):
 def __getattr__(self,k):
  return 0x100000 if k.isupper() else object
for _n,_a in [("decimal_scaled_u64",{"ToolError":_TE,"Done":type("Done",(Exception,),{}),"Image":object,"Machine":object,"U64":(1<<64)-1,"INPUT":0x100000}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]})]:
 _m=_Stub(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('node115_cursor_scalar')
class T(unittest.TestCase):
 def test_bad(self):
  for d in [b'\xc3(',b'\xc0\x80',b'\xf5\x80\x80\x80',b'\xed\xa0\x80']:
   with self.assertRaises(ValueError):m.model(d,0,len(d))
 def test_ok(self):
  self.assertEqual(m.model(b'a',0,1),(1,97,1))
  self.assertEqual(m.model('\u00e9'.encode(),0,2),(1,0xe9,2))

if __name__=='__main__':unittest.main()
