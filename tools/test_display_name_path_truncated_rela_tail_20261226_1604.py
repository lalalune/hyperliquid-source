import hashlib, importlib.util, struct, sys, tempfile, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs:(None,[])},'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},'numpy':{},'gate_callee_static':{},'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0},'capstone.x86':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_OP_REG':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k):
  return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import display_name_path_115 as m
class _Img:
 def __init__(self,data,secs): self.data=data; self.sections=secs
 def section(self,name): return next(s for s in self.sections if s["name"]==name)
def _secs(rela_size):
 return [{"name":".rela.dyn","type":4,"offset":0,"size":rela_size},
         {"name":".dynsym","type":11,"offset":0,"size":24},
         {"name":".dynstr","type":3,"offset":0,"size":1}]
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  with self.assertRaises(ValueError):
   m.relocations(_Img(bytes(0x20),_secs(48)))
 def test_complete_rela(self):
  out=m.relocations(_Img(struct.pack("<QQq",0x1000,8,0x2000),_secs(24)))
  self.assertEqual(out,{0x1000:(8,0,0x2000,"",0)})
if __name__=="__main__": unittest.main()
