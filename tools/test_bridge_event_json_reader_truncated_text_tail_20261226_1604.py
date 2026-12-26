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
class _Mod(types.ModuleType):
 def __getattr__(self,k): return type(k,(),{})
_jr=_Mod("re007_json_identifier_reader_115")
class _Reject(ValueError): pass
_jr.Reject=_Reject; _jr.base=None; _jr.decode=None; _jr.WS_MASK=0
for _k in ("DATA_BASE","OWNED_BASE","IN_BASE","OUT_BASE","SENT","ERR_CODE","ERR_INV","ERR_STR","FIN","STR_ERR"):
 setattr(_jr,_k,0)
_ev=_Mod("bridge_event_name_codec_115")
_ev.SHA115=""; _ev.NAMES=(); _ev.TARGET=None; _ev.VISITORS=[(0x2000,)]
sys.modules["re007_json_identifier_reader_115"]=_jr
sys.modules["bridge_event_name_codec_115"]=_ev
import bridge_event_json_reader_115 as m
class Tail(unittest.TestCase):
 def test_truncated_text(self):
  m.elf_index.sections=lambda data:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError):
   m.visitor_call_census(bytes(0x20),[{"start":0x1000,"end":0x1040,"lsda":None}])
 def test_complete_tail_call(self):
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  m.elf_index.sections=lambda data:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":len(body)}]
  rows=m.visitor_call_census(bytes(body),[{"start":0x1000,"end":0x1020,"lsda":None}])
  self.assertEqual(rows,[(0x1000+i,0x2000,0x1000,0x20,"none")])
if __name__=="__main__": unittest.main()
