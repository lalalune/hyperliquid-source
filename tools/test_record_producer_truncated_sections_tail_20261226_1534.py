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
import record_producer_static as m
class Tail(unittest.TestCase):
 def test_truncated_text(self):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  m.fde_extents=lambda data:(None,[],None)
  with self.assertRaises(ValueError):
   m.caller_census(bytes(0x20))
  with self.assertRaises(ValueError):
   m.rip_references(bytes(0x20),0x2000)
 def test_truncated_rela(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError):
   m.slot_census(bytes(0x20))
 def test_complete(self):
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  m.CENSUS_SUBJECTS={0x2000:"x"}
  m.EXPECTED_CALLERS={"x":[{"site":hex(0x1000+i),"containing_fde":None}]}
  m.EXPECTED_LEA_REFS={}
  m.fde_extents=lambda data:(None,[],None)
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  out=m.caller_census(bytes(body))
  self.assertEqual(out["direct_call_sites"]["x"][0]["site"],hex(0x1000+i))
  body2=bytearray(0x20); body2[0:3]=b"\x48\x8d\x05"
  struct.pack_into("<i",body2,3,0x2000-(0x1000+7))
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body2)}]
  self.assertEqual(m.rip_references(bytes(body2),0x2000),[0x1000])
if __name__=="__main__": unittest.main()
