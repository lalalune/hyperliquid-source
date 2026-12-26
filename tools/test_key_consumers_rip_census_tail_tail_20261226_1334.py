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
import key_consumers_static as m
class Tail(unittest.TestCase):
 def run_rip(self,body,target=0x2000):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  return m.rip_references(bytes(body),target)
 def test_tail_ff(self):
  body=bytearray(0x20); i=len(body)-6; body[i:i+2]=b"\xff\x15"
  struct.pack_into("<i",body,i+2,0x2000-(0x1000+i+6))
  self.assertEqual(self.run_rip(body),[0x1000+i])
 def test_truncated_gate_opcode(self):
  body=bytearray(0x20); body[-1]=0xe8
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  m.GATE_CALLERS={"gate_c":[],"gate_a":[]}; m.rela_entries=lambda data:{}
  self.assertEqual(m.gate_call_census(bytes(body))["gate_c"],[])
if __name__=="__main__": unittest.main()
