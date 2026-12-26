import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_attrs in {'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},'fde_extents':{'fde_extents':lambda data:([],[],[]),'eh_frame_records':lambda *a,**k:[]},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None}}.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import insert_return_static as m
class Tail(unittest.TestCase):
 def test_truncated_tail_not_a_site(self):
  base=0x1000; target=base+0x1f+5  # rel 0 from a truncated tail opcode
  blob=bytearray(0x20); blob[-1]=0xE8
  m.sections=lambda data:[{"name":".text","address":base,"offset":0,"size":len(blob)}]
  m.OWNERS={"insert":(target,)}; seen=[]
  m.check=lambda cond,msg: seen.append(cond)
  self.assertEqual(m.insert_call_sites(bytes(blob)),[])
if __name__=="__main__": unittest.main()
