import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_attrs in {'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},'fde_extents':{'fde_extents':lambda data:([],[],[]),'eh_frame_records':lambda *a,**k:[]},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None}}.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import lu_lazylock_global_static as m
class Tail(unittest.TestCase):
 def test_tail_e8_reaches_census(self):
  # A tail E8 to INIT_FN must be seen: census then trips its pinned
  # site checks (different message) instead of passing the scan.
  base=0x1000; blob=bytearray(0x40); off=len(blob)-5; blob[off]=0xE8
  struct.pack_into("<i",blob,off+1,m.INIT_FN-(base+off+5))
  m.sections=lambda data:[{"name":".text","offset":0,"size":len(blob),"address":base,"type":1}]
  m.fde_extents=lambda data:(None,[],None)
  m.require=lambda cond,msg: None
  out=m.text_census(bytes(blob))
  self.assertEqual(out["rel32_direct_references"]["init_fn"],[hex(base+off)])
if __name__=="__main__": unittest.main()
