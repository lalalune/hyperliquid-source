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
import node115_reverse_word256 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  secs=[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError): m.relocations(bytes(0x20),secs)
 def test_complete(self):
  data=struct.pack("<QQq",0x64862f0,8,m.START)+struct.pack("<QQq",0x6487058,8,m.START)
  secs=[{"name":".rela.dyn","offset":0,"size":48},
        {"name":".data.rel.ro","address":0x6486000,"offset":0,"size":0x2000}]
  rows=m.relocations(data,secs)
  self.assertEqual([r["slot_va"] for r in rows],[0x64862f0,0x6487058])
if __name__=="__main__": unittest.main()
