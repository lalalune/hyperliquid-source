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
import record_element_drops_static as m
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError):
   m._relocations(bytes(0x20))
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":25}]
  with self.assertRaises(ValueError):
   m._relocations(bytes(0x40))
 def test_truncated_text(self):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError):
   m.direct_call_census(bytes(0x20))
 def test_complete(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":24}]
  self.assertEqual(m._relocations(struct.pack("<QQq",0x1000,8,0x2000)),{0x1000:{"type":8,"symbol":0,"addend":0x2000}})
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  m.CALL_CENSUS_TARGETS={"x":0x2000}
  m.fde_extents=lambda data:(None,[{"start":0x1000,"end":0x1020}],None)
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  out=m.direct_call_census(bytes(body))
  self.assertEqual(out["x"]["sites"],[hex(0x1000+i)])
if __name__=="__main__": unittest.main()
