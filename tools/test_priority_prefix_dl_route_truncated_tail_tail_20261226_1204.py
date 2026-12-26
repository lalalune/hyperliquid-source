import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_attrs in {'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},'fde_extents':{'fde_extents':lambda data:([],[],[]),'eh_frame_records':lambda *a,**k:[]},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None}}.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import hashlib
import priority_prefix_dl_route_static as m
class Tail(unittest.TestCase):
 def test_truncated_tail_skipped(self):
  a=0x1000; body=bytearray(0x20); body[-1]=0xE8; body=bytes(body)
  spec={"fde":(a,a+len(body),hashlib.sha256(body).hexdigest()),"caller":"c","sites":[]}
  m.CALLERS={"c":{"fde":(0x2000,0x2010)}}
  m.read=lambda data,va,n:(va-a,body)
  out=m.parent_wiring(b"","k",spec)
  self.assertEqual(out["call_sites"],[])
if __name__=="__main__": unittest.main()
