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
m=load('json_pretty_writers_115')
HEX=b'0123456789abcdef'
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):m.ref_escape(b'\x00',b'',HEX)
  with self.assertRaises(ValueError):m.ref_escape(b'a',m.CANON_ESCAPE,b'0123')
 def test_ok(self):
  self.assertEqual(m.ref_escape(b'\x01"',m.CANON_ESCAPE,HEX),b'\\u0001\\"')
  self.assertEqual(m.ref_escape(b'abc',m.CANON_ESCAPE,HEX),b'abc')

if __name__=='__main__':unittest.main()
