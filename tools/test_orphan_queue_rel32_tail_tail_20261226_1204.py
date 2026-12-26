import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_attrs in {'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},'fde_extents':{'fde_extents':lambda data:([],[],[]),'eh_frame_records':lambda *a,**k:[]},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None}}.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import orphan_queue_writer_static as m
class Tail(unittest.TestCase):
 def test_e8_in_final_five(self):
  base,target=0x1000,0x2000; blob=bytearray(0x20); off=len(blob)-5; blob[off]=0xE8
  struct.pack_into("<i",blob,off+1,target-(base+off+5))
  secs={".text":{"addr":base,"offset":0,"size":len(blob)}}
  out=m.rel32_census(bytes(blob),secs,[],{"t":target})
  self.assertEqual([s["site"] for s in out["t"]],[hex(base+off)])
if __name__=="__main__": unittest.main()
