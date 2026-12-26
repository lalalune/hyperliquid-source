import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:(None,[])},
 'fde_extents':{'fde_extents':lambda data:(None,[],[]),'eh_frame_records':lambda *a,**k:(None,[])},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None},
 'gate_callee_static':{'_bindings':None,'_body_export':None,'_decode':None,'_digest':None,'_fde_index':None,'_rela_entries':None},
 're16_state_materialize115':{'BINARY':Path('.'),'SHA256':'','M64':(1<<64)-1,'ToolError':Exception,'Boundary':object,'fail':lambda m:(_ for _ in ()).throw(Exception(m)),'decode':lambda *a,**k:None,'BODY':0,'COMPOSER':0,'CTOR_SLOT':0,'ENTRY_SP':0,'IN_AT':0,'IN_SIZE':0,'MEMCPY_SLOT':0,'OUT_SIZE':0,'OUT_SLACK':0,'SAVED':0,'SAVED_REGS':(),'SHA':'','STACK_FILL':0,'STACK_TOP':0,'SUB_SIZE':0,'UNWIND_RESUME':0,'M':0,'Image':object,'Stream':object,'TraceMachine':object,'call_sites':lambda *a,**k:[],'caller_scan':lambda *a,**k:[],'clobber':lambda *a,**k:None,'fde_rows':lambda *a,**k:[],'make_case':lambda *a,**k:None,'model':lambda *a,**k:None,'put':lambda *a,**k:None,'static_evidence':lambda *a,**k:{},'sweep_padded':lambda *a,**k:None}}
for _n,_attrs in _STUBS.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import re16_state_load_chain115 as m
BASE=0x100000
class Tail(unittest.TestCase):
 def run_users(self,blob,slot=0x200000):
  image=types.SimpleNamespace(text={"address":BASE,"offset":0,"size":len(blob)},data=bytes(blob))
  return m.slot_users(image,slot)
 def test_ff15_in_final_six(self):
  blob=bytearray(0x20); off=len(blob)-6; blob[off:off+2]=b"\xff\x15"
  struct.pack_into("<i",blob,off+2,0x200000-(BASE+off+6))
  self.assertEqual(self.run_users(blob),[BASE+off])
 def test_ff25_one_before_tail(self):
  blob=bytearray(0x20); off=len(blob)-7; blob[off:off+2]=b"\xff\x25"
  struct.pack_into("<i",blob,off+2,0x200000-(BASE+off+6))
  self.assertEqual(self.run_users(blob),[BASE+off])
if __name__=="__main__": unittest.main()
