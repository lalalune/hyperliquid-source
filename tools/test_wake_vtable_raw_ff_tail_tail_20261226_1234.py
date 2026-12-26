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
import wake_vtable_callmut_static as m
class Tail(unittest.TestCase):
 def run_census(self,blob):
  elf=types.SimpleNamespace(text=lambda:(0x100000,bytes(blob)))
  return m._raw_ff_census(elf)
 def test_disp8_in_final_three(self):
  blob=bytearray(0x20); blob[-3:]=b"\xff\x50\x18"
  self.assertEqual(self.run_census(blob)["disp_0x18"],1)
 def test_disp32_sib_in_final_seven(self):
  blob=bytearray(0x20); blob[-7:]=b"\xff\x94\x00\x18\x00\x00\x00"
  self.assertEqual(self.run_census(blob)["disp_0x18"],1)
 def test_reg_form_in_final_two(self):
  blob=bytearray(0x20); blob[-2:]=b"\xff\xd0"
  self.assertEqual(self.run_census(blob)["reg_form"],1)
 def test_truncated_disp32_not_counted(self):
  blob=bytearray(0x20); blob[-4:]=b"\xff\x90\x18\x00"
  self.assertEqual(self.run_census(blob)["disp_0x18"],0)
if __name__=="__main__": unittest.main()
