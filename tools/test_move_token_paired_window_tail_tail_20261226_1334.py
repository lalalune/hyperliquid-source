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
import move_token_paired_sites_115 as m
class Tail(unittest.TestCase):
 def test_tail_rcx_load(self):
  win=bytearray(16); win[12:16]=b"\x48\x8b\x48\x58"
  self.assertEqual(m._rcx_plus58_load(bytes(win)),12)
 def test_tail_slot_call(self):
  win=bytearray(0xc0); i=len(win)-6
  win[i-3:i]=b"\x48\x89\xde"; win[i:i+2]=b"\xff\x15"
  struct.pack_into("<i",win,i+2,m.CLS_SLOT-(0x1000+i+6))
  m.read_va=lambda data,lo,size:bytes(win)
  self.assertEqual(m._index_reg(b"",0x1000+0xc0),
                   ("slot 0x64e7b20 rsi","rbx",0x1000+i-3))
if __name__=="__main__": unittest.main()
