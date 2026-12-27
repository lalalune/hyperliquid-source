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
import re015_build_selection_115 as m
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  secs=[{"name":".rela.dyn","type":4,"offset":0,"size":48}]
  with self.assertRaises(ValueError):
   m.relocations(bytes(0x20),secs,[0x1000])
 def test_complete_rela(self):
  secs=[{"name":".rela.dyn","type":4,"address":0,"flags":0,"offset":0,"size":24},
        {"name":".data","type":1,"address":0x1000,"offset":0,"size":8,"flags":3}]
  out=m.relocations(struct.pack("<QQq",0x1000,8,0x2000),secs,[0x1000])
  self.assertEqual(out[0x1000]["addend_va"],hex(0x2000))
if __name__=="__main__": unittest.main()
