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
import timeout_cache_object_static as m
class Tail(unittest.TestCase):
 def test_rel32_in_final_five(self):
  base,target=0x1000,0x2000; blob=bytearray(0x20); off=len(blob)-5; blob[off]=0xE9
  struct.pack_into("<i",blob,off+1,target-(base+off+5))
  secs={".text":{"addr":base,"offset":0,"size":len(blob)}}
  self.assertEqual(m.rel32_census(bytes(blob),secs,[target]),{target:[(base+off,"jmp")]})
 def test_rip_disp32_in_final_four(self):
  base,g=0x1000,0x3000; blob=bytearray(0x20)
  struct.pack_into("<i",blob,len(blob)-4,g-(base+len(blob)))
  secs={".text":{"addr":base,"offset":0,"size":len(blob)}}
  out=m.rip_census(bytes(blob),secs,[(base,base+len(blob))],{"g":g})
  self.assertEqual(out,{"g":[{"disp_end":hex(base+len(blob)),"in_body":hex(base)}]})
if __name__=="__main__": unittest.main()
