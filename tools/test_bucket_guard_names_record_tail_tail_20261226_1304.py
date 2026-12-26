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
import bucket_guard_names_115 as m
class Tail(unittest.TestCase):
 def run_rf(self,raw,va=0x1000):
  m.read_va=lambda data,a,size:(0,bytes(raw))
  return m.record_follows(b"",va)
 def test_tail_call(self):
  raw=bytearray(0x30); i=len(raw)-6; raw[i:i+2]=b"\xff\x15"
  struct.pack_into("<i",raw,i+2,m.RECORD_SLOT-(0x1000+5+i+6))
  self.assertEqual(self.run_rf(raw),0x1000+5+i)
 def test_truncated_not_counted(self):
  raw=bytearray(0x30); raw[-2:]=b"\xff\x15"
  with self.assertRaises(ValueError): self.run_rf(raw)
if __name__=="__main__": unittest.main()
