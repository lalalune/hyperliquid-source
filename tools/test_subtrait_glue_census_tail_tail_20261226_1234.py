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
import subtrait_groups as m
class Tail(unittest.TestCase):
 def run_glue(self,blob):
  m.read=lambda data,va,size: bytes(blob)
  return m.glue_record(b"",{0x1000:{"bytes":len(blob)}},0x1000)
 def test_tail_be_is_last_size(self):
  blob=bytearray(0x20); blob[0x10]=0xBE; struct.pack_into("<I",blob,0x11,0x10)
  blob[-5]=0xBE; struct.pack_into("<I",blob,len(blob)-4,0x18)
  self.assertEqual(self.run_glue(blob)["dealloc_size"],0x18)
 def test_tail_e8_is_first_call(self):
  blob=bytearray(0x20); blob[0x10]=0xBE; struct.pack_into("<I",blob,0x11,0x10)
  off=len(blob)-5; blob[off]=0xE8; struct.pack_into("<i",blob,off+1,0x2000-(0x1000+off+5))
  self.assertEqual(self.run_glue(blob)["first_call_target"],"0x2000")
if __name__=="__main__": unittest.main()
