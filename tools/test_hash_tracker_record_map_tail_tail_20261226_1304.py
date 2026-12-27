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
import hash_signature_tracker_record_115 as m
class Tail(unittest.TestCase):
 def run_map(self,code):
  m.text=lambda data:(0x1000,bytes(code))
  return m.map_references(b"")
 def test_complete_tail_and_truncated(self):
  code=bytearray(0x20); code[0:3]=b"\x48\x8b\x05"
  struct.pack_into("<i",code,3,m.LOCK-(0x1000+7)); code[-3:]=b"\x48\x8b\x05"
  self.assertEqual(self.run_map(code),[0x1000])
 def test_truncated_lock_and_c7(self):
  for pat in (b"\xf0\x48\x0f\xb1\x05",b"\x48\xc7\x05"):
   code=bytearray(0x20); code[-len(pat):]=pat
   self.assertEqual(self.run_map(code),[])
if __name__=="__main__": unittest.main()
