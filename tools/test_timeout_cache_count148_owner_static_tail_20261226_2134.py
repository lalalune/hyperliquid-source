import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'eh_frame_records':lambda data,secs=None:([],[])},'freeze_snapshot_115':{},'numpy':{},'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0,'CS_GRP_CALL':0,'CS_GRP_JUMP':0},'capstone.x86_const':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_a in _STUBS.items():
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _a.items()]; sys.modules[_n]=_m
import timeout_cache_count148_owner_static as m
def _elf(rows):
 data=bytearray(512); shoff=128
 struct.pack_into("<Q",data,0x28,shoff); struct.pack_into("<HH",data,0x3a,64,len(rows))
 for i,(typ,off,size,link,entsize) in enumerate(rows):
  struct.pack_into("<IIQQQQIIQQ",data,shoff+i*64,0,typ,0,0,off,size,link,0,8,entsize)
 return data
class Tail(unittest.TestCase):
 def test_signed_addend_and_tails(self):
  row=struct.pack("<QQq",0x1000,8,-8)
  data=_elf([(4,300,24,0,24)]); data[300:324]=row
  self.assertEqual(m.rela_map(bytes(data)),({0x1000:-8},{}))
  dup=row+struct.pack("<QQq",0x1000,8,0x2000)
  data=_elf([(4,300,48,0,24)]); data[300:348]=dup
  with self.assertRaisesRegex(ValueError,"duplicate"): m.rela_map(bytes(data))
  data=_elf([(4,300,25,0,24)]); data[300:324]=row
  with self.assertRaisesRegex(ValueError,"truncated"): m.rela_map(bytes(data))
  data=_elf([(4,480,48,0,24)]); data[480:504]=row
  with self.assertRaisesRegex(ValueError,"truncated"): m.rela_map(bytes(data))

if __name__=='__main__': unittest.main()
