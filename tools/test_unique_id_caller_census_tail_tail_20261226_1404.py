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
import unique_id_human_string115 as m
class Tail(unittest.TestCase):
 def test_tail_call(self):
  off,size,va=0x1418300,0x4fd88a0,0x1419300
  data=bytearray(off+0x20); i=0x20-5; data[off+i]=0xe8
  struct.pack_into("<i",data,off+i+1,0x2000000-(va+i+5))
  m.read_binary=lambda path:bytes(data)
  self.assertEqual(m.find_callers("x",0x2000000),[va+i])
if __name__=="__main__": unittest.main()
