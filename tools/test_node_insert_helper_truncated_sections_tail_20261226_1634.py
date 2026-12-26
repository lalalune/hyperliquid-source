import hashlib, importlib.util, struct, sys, tempfile, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs:(None,[])},'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},'numpy':{},'gate_callee_static':{},'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0},'capstone.x86':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_OP_REG':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k):
  return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import node_insert_helper_index_use_static as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError): m.relative_relocations(bytes(0x20))
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":25}]
  with self.assertRaises(ValueError): m.relative_relocations(bytes(0x40))
  m.sections=lambda data:[{"name":".dynsym","offset":0,"size":24},{"name":".dynstr","offset":0,"size":0x40},{"name":".rela.dyn","offset":0,"size":0}]
  with self.assertRaises(ValueError): m.glob_dat_symbols(bytes(0x20))
 def test_complete(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":24}]
  self.assertEqual(m.relative_relocations(struct.pack("<QQq",0x1000,8,0x2000)),{0x1000:0x2000})
  data=bytearray(0x60); data[0x18:0x1c]=b"\x00foo"
  data[0x20:0x38]=struct.pack("<QQq",0x3000,(1<<32)|6,0)
  struct.pack_into("<I",data,0x58,1)
  m.sections=lambda d:[{"name":".dynsym","offset":0x40,"size":48},{"name":".dynstr","offset":0x18,"size":5},{"name":".rela.dyn","offset":0x20,"size":24}]
  self.assertEqual(m.glob_dat_symbols(bytes(data)),{0x3000:"foo"})
if __name__=="__main__": unittest.main()
