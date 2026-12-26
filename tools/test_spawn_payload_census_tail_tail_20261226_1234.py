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
import spawn_payload_fields_static as m
BASE=0x100000
def setup(blob):
 m.sections=lambda data:[{"name":".text","address":BASE,"offset":0,"size":len(blob)}]
 return bytes(blob)
class Tail(unittest.TestCase):
 def test_ff15_in_final_six(self):
  blob=bytearray(0x20); off=len(blob)-6; blob[off:off+2]=b"\xff\x15"
  struct.pack_into("<i",blob,off+2,0x200000-(BASE+off+6))
  self.assertEqual(m.rip_references(setup(blob),0x200000),[BASE+off])
 def test_window_tail_and_truncated_c7(self):
  m.TABLE_BASE,m.TABLE_END=0x200000,0x200100
  blob=bytearray(0x20); off=len(blob)-6; blob[off:off+2]=b"\x8d\x05"
  struct.pack_into("<i",blob,off+2,0x200000-(BASE+off+6))
  self.assertIn(BASE+off,m._window_raw_scan(setup(blob)))
  blob=bytearray(0x20); off=len(blob)-7; blob[off:off+2]=b"\xc7\x05"
  struct.pack_into("<i",blob,off+2,0x200000-(BASE+off+11))
  self.assertNotIn(BASE+off,m._window_raw_scan(setup(blob)))
 def test_caller_census_truncated_tail(self):
  blob=b"\xe8\x01\xe9"; setup(blob)
  m.fde_extents=lambda data:(None,[],None)
  m.EXPECTED_CALLERS={n:[] for n in m.CENSUS_SUBJECTS.values()}; m.EXPECTED_LEA_REFS={}
  out=m.caller_census(blob)
  self.assertTrue(all(not v for v in out["direct_call_sites"].values()))
if __name__=="__main__": unittest.main()
