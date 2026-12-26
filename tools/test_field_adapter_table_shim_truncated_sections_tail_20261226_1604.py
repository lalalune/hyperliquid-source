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
import field_adapter_table_shim_static as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError): m.relocations(bytes(0x20))
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":25}]
  with self.assertRaises(ValueError): m.relocations(bytes(0x40))
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError): m.direct_refs(bytes(0x20),0xe8)
  m.sections=lambda data:[{"name":".data","type":1,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError): m.raw_va_occurrences(bytes(0x20),0)
 def test_complete(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":24}]
  by_off,by_add,_=m.relocations(struct.pack("<QQq",0x1000,8,0x2000))
  self.assertEqual(by_off,{0x1000:[(8,0x2000)]}); self.assertEqual(by_add,{0x2000:[0x1000]})
  body=bytearray(0x20); i=len(body)-5; body[i]=0xe8
  struct.pack_into("<i",body,i+1,m.OWNER[0]-(0x1000+i+5))
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":len(body)}]
  self.assertEqual(m.direct_refs(bytes(body),0xe8),1)
  raw=struct.pack("<Q",m.OWNER[0])
  m.sections=lambda data:[{"name":".data","type":1,"offset":0,"size":len(raw)}]
  self.assertEqual(m.raw_va_occurrences(raw,0),1)
if __name__=="__main__": unittest.main()
