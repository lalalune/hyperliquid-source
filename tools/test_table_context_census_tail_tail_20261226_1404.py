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
import table_context_producers_static as m
class Tail(unittest.TestCase):
 def run_census(self,body):
  secs=[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  return m._census(bytes(body),secs,{0x1000:(0x1100,)},[0x1000],{0x2000},
                   lambda caller:{})[0]
 def test_truncated_tail_call(self):
  body=bytearray(0x20); body[-1]=0xe8
  self.assertEqual(self.run_census(body),{0x2000:[]})
 def test_complete_tail_call(self):
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  secs=[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  rows={0x1000+i:("e8"+body[i+1:i+5].hex(),)}
  got=m._census(bytes(body),secs,{0x1000:(0x1100,)},[0x1000],{0x2000},
                lambda caller:rows)[0]
  self.assertEqual(got,{0x2000:[(0x1000+i,0x1000)]})
if __name__=="__main__": unittest.main()
