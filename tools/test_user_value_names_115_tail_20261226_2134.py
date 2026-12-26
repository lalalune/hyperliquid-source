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
import user_value_names_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.sections=lambda d:[{"name":".rodata","type":1,"flags":2,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.read_va(bytes(8),0x1000,16)
  row=struct.pack("<QQq",0x1000,8,0x2000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":48}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.relative_relocations(row)
  dup=row+struct.pack("<QQq",0x1000,8,0x3000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":48}]
  with self.assertRaisesRegex(ValueError,"duplicate"): m.relative_relocations(dup)
  m.sections=lambda d:[{"name":".text","type":1,"address":0x4000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.dispatch_census(bytes(8))
  m.sections=lambda d:[{"name":".text","type":1,"address":0x4000,"offset":0,"size":4},{"name":".text","type":1,"address":0x5000,"offset":4,"size":4}]
  with self.assertRaisesRegex(ValueError,"one .text"): m.dispatch_census(bytes(8))
 def test_complete(self):
  m.sections=lambda d:[{"name":".rodata","type":1,"flags":2,"address":0x1000,"offset":0,"size":4}]
  self.assertEqual(m.read_va(b"abcd",0x1000,4),b"abcd")
  row=struct.pack("<QQq",0x1000,8,0x2000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":24}]
  self.assertEqual(m.relative_relocations(row),{0x1000:0x2000})

if __name__=='__main__': unittest.main()
