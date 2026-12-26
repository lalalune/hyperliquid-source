import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:(None,[])},
 'fde_extents':{'fde_extents':lambda data:(None,[]),'eh_frame_records':lambda data,secs:(None,[])},
 'numpy':{},
 'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0},
 'capstone.x86':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_OP_REG':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k):
  if k.startswith('_'): raise AttributeError(k)
  return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import packet_cell_producers_static as m
class Tail(unittest.TestCase):
 def test_truncated_text(self):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError):
   m._text(bytes(0x20))
 def test_complete_text(self):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":4}]
  sec,raw=m._text(b"abcd")
  self.assertEqual(raw,b"abcd")
if __name__=="__main__": unittest.main()
