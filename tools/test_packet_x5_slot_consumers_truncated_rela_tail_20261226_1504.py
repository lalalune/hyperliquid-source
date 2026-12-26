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
import packet_x5_slot_consumers as m
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  secs=[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError):
   m.relocations(bytes(0x20),secs)
  secs=[{"name":".rela.dyn","offset":0,"size":25}]
  with self.assertRaises(ValueError):
   m.relocations(bytes(0x40),secs)
 def test_complete_rela(self):
  secs=[{"name":".rela.dyn","offset":0,"size":24}]
  out,sec=m.relocations(struct.pack("<QQq",0x1000,8,0x2000),secs)
  self.assertEqual(out,[{"offset":0x1000,"type":8,"addend":0x2000}])
if __name__=="__main__": unittest.main()
