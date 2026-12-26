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
import phase_producer_static as m
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError):
   m.rela_entries(bytes(0x20))
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":25}]
  with self.assertRaises(ValueError):
   m.rela_entries(bytes(0x40))
 def test_truncated_text(self):
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError):
   m.rip_references(bytes(0x20),0x2000)
 def test_complete(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":24}]
  self.assertEqual(m.rela_entries(struct.pack("<QQq",0x1000,8,0x2000)),{0x1000:(8,0,0x2000)})
  body=bytearray(0x20); body[0:3]=b"\x48\x8d\x05"
  struct.pack_into("<i",body,3,0x2000-(0x1000+7))
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  self.assertEqual(m.rip_references(bytes(body),0x2000),[0x1000])
if __name__=="__main__": unittest.main()
