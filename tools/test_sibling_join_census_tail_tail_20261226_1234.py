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
import sibling_join_ownership_static as m
BASE=0x100000
def setup(blob):
 m._text=lambda data:({"address":BASE},bytes(blob)); m._starts=lambda data:[BASE]
class Tail(unittest.TestCase):
 def test_e8_tail_and_truncated(self):
  blob=bytearray(0x20); off=len(blob)-5; blob[off]=0xE8
  struct.pack_into("<i",blob,off+1,0x200000-(BASE+off+5)); setup(blob)
  self.assertEqual(m._e8_census(b"",{"t":0x200000}),{"t":[{"site":hex(BASE+off),"body":hex(BASE)}]})
  setup(b"\xe8\x01")
  self.assertEqual(m._e8_census(b"",{"t":0x200000}),{"t":[]})
 def test_slot_tail_and_truncated(self):
  blob=bytearray(0x20); off=len(blob)-6; blob[off:off+2]=b"\xff\x15"
  struct.pack_into("<i",blob,off+2,0x200000-(BASE+off+6)); setup(blob)
  self.assertEqual(m._slot_sites(b"",0x200000),[{"site":hex(BASE+off),"body":hex(BASE),"kind":"call"}])
  setup(b"\xff\x15\x01")
  self.assertEqual(m._slot_sites(b"",0x200000),[])
 def test_lea_truncated_tail(self):
  setup(b"\x48\x8d\x05\x01")
  m.ENTRIES=[(0x200000,0,"r")]; m.SPAWN_OF={"r":"s"}; m.OWNERS={"s":(BASE,BASE+0x100)}
  with self.assertRaises(ValueError):
   m.lea_census(b"")
if __name__=="__main__": unittest.main()
