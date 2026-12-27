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
import types as _t
_tail=_t.ModuleType('tools.re19_json_number_tail_115')
_tail.DEFAULT=None
_tail.finish_model=lambda coeff,scale,pos,env,default,trace,state:(0,coeff)
_pkg=_t.ModuleType('tools');_pkg.__path__=[]
sys.modules.setdefault('tools',_pkg);sys.modules['tools.re19_json_number_tail_115']=_tail
m=load('re19_json_long_significand_115')
ENV={'table':[1.0],'scale':1.0}
class T(unittest.TestCase):
 def test_bad(self):
  self.assertEqual(m.finish_long_fraction(b'9',0,100,-2,True,ENV).bits,101)
  self.assertEqual(m.finish_long_fraction(b'5001',0,100,-2,True,ENV).bits,101)
 def test_ok(self):
  self.assertEqual(m.finish_long_fraction(b'4999',0,100,-2,True,ENV).bits,100)
  self.assertEqual(m.finish_long_fraction(b'',0,100,-2,True,ENV).bits,100)

if __name__=='__main__':unittest.main()
