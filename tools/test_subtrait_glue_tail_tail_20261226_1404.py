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
import subtrait_groups as m
class Tail(unittest.TestCase):
 def run_glue(self,raw):
  m.read=lambda data,va,size:bytes(raw)
  return m.glue_record(b"",{0x1000:{"bytes":len(raw)}},0x1000)
 def test_tail_size_and_call(self):
  raw=bytearray(0x20); i=len(raw)-5; raw[i]=0xbe
  struct.pack_into("<I",raw,i+1,0x40)
  self.assertEqual(self.run_glue(raw)["dealloc_size"],0x40)
  raw=bytearray(0x20); raw[0]=0xbe; struct.pack_into("<I",raw,1,0x40)
  i=len(raw)-5; raw[i]=0xe8; struct.pack_into("<i",raw,i+1,0x2000-(0x1000+i+5))
  self.assertEqual(self.run_glue(raw)["first_call_target"],"0x2000")
if __name__=="__main__": unittest.main()
