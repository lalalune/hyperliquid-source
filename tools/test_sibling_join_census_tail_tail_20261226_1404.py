import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:(None,[])},
 'foundation_millis':{'decode_export':lambda *a,**k:None},
 'fde_extents':{'fde_extents':lambda data:(None,[],[])},
 'gate_callee_static':{'_bindings':lambda *a,**k:None,'_body_export':lambda *a,**k:None,'_decode':lambda *a,**k:None,'_digest':lambda *a,**k:None,'_fde_index':lambda *a,**k:None,'_rela_entries':lambda *a,**k:None},
 'freeze_snapshot_115':{'RELATIVE':0,'SHA256':'','TARGET':Path('.'),'direct_calls':lambda *a,**k:[],'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda *a,**k:{},'rip_target':lambda *a,**k:0,'text':lambda data:(0,b''),'frame':lambda *a,**k:(0,0)}}
for _n,_attrs in _STUBS.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import sibling_join_ownership_static as m
class Tail(unittest.TestCase):
 def setup_body(self,body):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  m.unwind_index=lambda data:(None,[{"start":0x1000,"end":0x1100}])
  return bytes(body)
 def test_truncated_tail_forms(self):
  body=bytearray(0x20); body[-3:]=b"\x48\x8d\x05"
  m.ENTRIES=[(0x2000,"L","dispatcher_v1")]; m.SPAWN_OF={"dispatcher_v1":"spawn_v1"}
  m.OWNERS={"spawn_v1":(0x1000,0x1100)}
  try:
   m.lea_census(self.setup_body(body)); self.fail("coverage check")
  except struct.error:
   self.fail("truncated lea crashed census")
  except Exception:
   pass
  body=bytearray(0x20); body[-1]=0xe8
  self.assertEqual(m._e8_census(self.setup_body(body),{"x":0x2000}),{"x":[]})
  body=bytearray(0x20); body[-2:]=b"\xff\x15"
  self.assertEqual(m._slot_sites(self.setup_body(body),0x2000),[])
 def test_complete_tail_call(self):
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  self.assertEqual(m._e8_census(self.setup_body(body),{"x":0x2000}),
                   {"x":[{"site":hex(0x1000+i),"body":"0x1000"}]})
if __name__=="__main__": unittest.main()
