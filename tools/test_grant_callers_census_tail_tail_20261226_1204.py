import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_attrs in {'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},'fde_extents':{'fde_extents':lambda data:([],[],[]),'eh_frame_records':lambda *a,**k:[]},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None}}.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import node115_lu_grant_callers as m
class Tail(unittest.TestCase):
 def test_tail_forms(self):
  base=0x1000; blob=bytearray(0x40)
  # FF15 slot call ending at end-? place E8 to GRANT target in final five
  tgt=getattr(m,"GRANT_FDE",getattr(m,"FDE_START",None))
  off=len(blob)-5; blob[off]=0xE8; struct.pack_into("<i",blob,off+1,tgt-(base+off+5))
  by={".text":(base,0,len(blob),None)}
  out=m.census(bytes(blob),by)
  self.assertEqual(out[0],1)
 def test_ff_in_final_six(self):
  base=0x1000; blob=bytearray(0x40); off=len(blob)-6
  blob[off]=0xFF; blob[off+1]=0x15; struct.pack_into("<i",blob,off+2,0x64E1000-(base+off+6))
  by={".text":(base,0,len(blob),None)}
  out=m.census(bytes(blob),by)
  self.assertGreaterEqual(out[1],1)
if __name__=="__main__": unittest.main()
