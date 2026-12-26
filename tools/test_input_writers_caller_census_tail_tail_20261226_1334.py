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
import input_writers_static as m
class Tail(unittest.TestCase):
 def run_census(self,body):
  m.fde_extents=lambda data:(None,[{"start":0x1000,"end":0x1100}],[])
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  m.CENSUS_SUBJECTS={0x2000:"x"}
  return m.caller_census(bytes(body))
 def test_truncated_tail_call(self):
  body=bytearray(0x20); body[-1]=0xe8
  m.EXPECTED_CALLERS={"x":[]}
  self.assertEqual(self.run_census(body)["direct_call_sites"],{"x":[]})
 def test_complete_tail_call(self):
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,0x2000-(0x1000+i+5))
  m.EXPECTED_CALLERS={"x":[{"site":hex(0x1000+i),"containing_fde":"0x1000..0x1100"}]}
  self.assertEqual(len(self.run_census(body)["direct_call_sites"]["x"]),1)
if __name__=="__main__": unittest.main()
