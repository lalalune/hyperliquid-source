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
import framer_writer_names_115 as m
class Tail(unittest.TestCase):
 def run_fs(self,code):
  m.read_va=lambda data,va,size:bytes(code)
  m.printable=lambda data,t:"abcdefgh"
  return m.first_string(b"",lambda s:(0x1000,0x1000+len(code)),0x1000)
 def test_truncated_tail_lea(self):
  code=bytearray(0x20); code[-3:]=b"\x48\x8d\x05"
  self.assertIsNone(self.run_fs(code))
 def test_complete_tail_lea(self):
  code=bytearray(0x20); i=len(code)-7; code[i:i+3]=b"\x48\x8d\x05"
  struct.pack_into("<i",code,i+3,0x2000-(0x1000+i+7))
  self.assertEqual(self.run_fs(code),[hex(0x1000+i),"0x2000","abcdefgh"])
if __name__=="__main__": unittest.main()
