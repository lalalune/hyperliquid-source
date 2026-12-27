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
import tc_parallel_abort115 as m
def _data(size=256):
 data=bytearray(size); struct.pack_into("<Q",data,40,64); struct.pack_into("<HH",data,58,64,1)
 return data
class Tail(unittest.TestCase):
 def setUp(self):
  m.eh_frame_records=lambda data,secs:([],[])
 def test_read_truncated(self):
  m.sections=lambda d:[{"name":".rodata","type":1,"address":0x1000,"offset":100,"size":64}]
  elf=m.Elf(bytes(_data(128)))
  with self.assertRaisesRegex(ValueError,"truncated"): elf.read(0x1000,64)
 def test_rela_tails(self):
  row=struct.pack("<QQq",0x1000,8,0x2000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"address":0x5000,"offset":128,"size":25}]
  data=_data(); data[128:152]=row
  with self.assertRaisesRegex(ValueError,"truncated"): m.Elf(bytes(data))
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"address":0x5000,"offset":128,"size":48}]
  data=_data(); data[128:176]=row+row
  with self.assertRaisesRegex(ValueError,"duplicate"): m.Elf(bytes(data))
  data=_data(); data[128:152]=row
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"address":0x5000,"offset":128,"size":24}]
  self.assertEqual(len(m.Elf(bytes(data)).relas),1)

if __name__=='__main__': unittest.main()
