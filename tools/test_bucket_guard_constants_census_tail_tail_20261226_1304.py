import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},
 'fde_extents':{'fde_extents':lambda data:(None,[],[])},
 'freeze_snapshot_115':{'RELATIVE':0,'SHA256':'','TARGET':Path('.'),'direct_calls':lambda *a,**k:[],'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda *a,**k:{},'rip_target':lambda *a,**k:0,'text':lambda data:(0,b'')}}
for _n,_attrs in _STUBS.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import bucket_guard_constants_115 as m
class Tail(unittest.TestCase):
 def test_tail_sib_disp32(self):
  raw=bytearray(16); raw[10]=0x84; raw[11]=0x23; struct.pack_into("<I",raw,12,0x238)
  self.assertEqual(m.base_operands(bytes(raw),3,{0x238}),[10])
 def test_control_early(self):
  raw=bytearray(16); raw[2]=0x84; raw[3]=0x23; struct.pack_into("<I",raw,4,0x238)
  self.assertEqual(m.base_operands(bytes(raw),3,{0x238}),[2])
if __name__=="__main__": unittest.main()
