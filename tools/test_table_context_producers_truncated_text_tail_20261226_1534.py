import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},
 'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs:(None,[])},
 'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},
 'numpy':{},'gate_callee_static':{},
 'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0},
 'capstone.x86':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_OP_REG':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k):
  return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import table_context_producers_static as m
class Tail(unittest.TestCase):
 def test_truncated_text(self):
  secs=[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError):
   m._census(bytes(0x20),secs,{},[],[0x2000],lambda va:{})
  with self.assertRaises(ValueError):
   m._store450_census(bytes(0x20),secs,{},[],lambda va:{})
 def test_complete_tail_call(self):
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  secs=[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  fdes={0x1000:(0x1020,)}; starts=[0x1000]
  rows={0x1000+i:("e8"+body[i+1:i+5].hex(),)}
  result,_=m._census(bytes(body),secs,fdes,starts,[0x2000],lambda va:rows)
  self.assertEqual(result[0x2000],[(0x1000+i,0x1000)])
if __name__=="__main__": unittest.main()
