import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:(None,[])},
 'foundation_millis':{'decode_export':lambda *a,**k:None},
 'fde_extents':{'fde_extents':lambda data:(None,[],[])},
 'freeze_snapshot_115':{'RELATIVE':0,'SHA256':'','TARGET':Path('.'),'direct_calls':lambda *a,**k:[],'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda *a,**k:{},'rip_target':lambda *a,**k:0,'text':lambda data:(0,b''),'frame':lambda *a,**k:(0,0)}}
for _n,_attrs in _STUBS.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import packet_cell_context_static as m
class Tail(unittest.TestCase):
 def run_indirect(self,body,rel):
  m.text_section=lambda data:(0x1000,bytes(body))
  m.relative_map=lambda data:rel
  m.sections=lambda data:[]
  m.EXPECTED_SPAWNS=[0x2000]
  return m.indirect_reference_census(b"")
 def test_tail_ff15_found(self):
  body=bytearray(0x20); i=len(body)-6; body[i:i+2]=b"\xff\x15"
  struct.pack_into("<i",body,i+2,0x3000-(0x1000+i+6))
  with self.assertRaises(Exception): self.run_indirect(body,{0x3000:0x2000})
 def test_tail_lea_found(self):
  body=bytearray(0x20); i=len(body)-7; body[i:i+3]=b"\x48\x8d\x05"
  struct.pack_into("<i",body,i+3,0x2000-(0x1000+i+7))
  with self.assertRaises(Exception): self.run_indirect(body,{})
 def test_clean_tail(self):
  self.assertEqual(self.run_indirect(bytearray(0x20),{}),
                   {"slot_calls":0,"lea_refs":0,"data_ptrs":0})
if __name__=="__main__": unittest.main()
