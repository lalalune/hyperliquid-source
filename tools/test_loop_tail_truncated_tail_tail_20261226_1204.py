import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_attrs in {'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},'fde_extents':{'fde_extents':lambda data:([],[],[]),'eh_frame_records':lambda *a,**k:[]},
 'foundation_millis':{'decode_export':lambda *a,**k:{},'require':lambda c,m:None}}.items():
 if importlib.util.find_spec(_n) is None:
  _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import loop_tail_callee_static as m
class Tail(unittest.TestCase):
 def _secs(self,blob,base=0x1000):
  m.sections=lambda data:[{"name":".text","offset":0,"size":len(blob),"address":base}]
 def test_truncated_call_not_a_site(self):
  base=0x1000; blob=bytearray(0x20); blob[-1]=0xE8; self._secs(blob,base)
  self.assertEqual(m.call_census(bytes(blob),base+0x20+5),{"calls":[],"jmps":[]})
 def test_truncated_lea_not_a_site(self):
  base=0x1000; blob=bytearray(0x20); blob[-3:]=bytes([0x48,0x8d,0x05]); self._secs(blob,base)
  m.LEA_TARGETS={"t":base+len(blob)-3+7}
  self.assertEqual(m.lea_census(bytes(blob)),{"t":[]})
if __name__=="__main__": unittest.main()
