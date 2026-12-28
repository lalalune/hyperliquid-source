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
m=load('ip_variant_json_2ff40_115')
class T(unittest.TestCase):
 def test_bad(self):
  ctx=[m.Buffer(64)]
  def writer(v,c):
   c[0]=m.Buffer(64);return 7
  with self.assertRaises(ValueError):m.write_ip_variant(None,ctx,writer)
 def test_ok(self):
  ctx=[m.Buffer(64)]
  self.assertEqual(m.write_ip_variant(None,ctx,lambda v,c:7),7)
  ctx=[m.Buffer(64)]
  def ok(v,c):
   c[0].append_bytes(b'1');return 0
  self.assertEqual(m.write_ip_variant(None,ctx,ok),0)
  self.assertEqual(ctx[0].bytes(),b'{"Ip":1}')

if __name__=='__main__':unittest.main()
