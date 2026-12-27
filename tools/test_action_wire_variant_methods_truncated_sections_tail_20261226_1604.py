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
import action_wire_variant_methods_115 as m
class Tail(unittest.TestCase):
 def _load(self,data,secs):
  m.DIGEST=hashlib.sha256(data).hexdigest()
  m.sections=lambda d:secs
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/"bin"; p.write_bytes(data)
   return m.load(p)
 def test_truncated_text(self):
  secs=[{"name":".text","type":1,"flags":6,"address":0x1000,"offset":0,"size":0x40},
        {"name":".rela.dyn","type":4,"flags":2,"address":0x2000,"offset":0,"size":0}]
  with self.assertRaises(ValueError): self._load(bytes(0x20),secs)
 def test_truncated_rela(self):
  secs=[{"name":".text","type":1,"flags":6,"address":0x1000,"offset":0,"size":0x20},
        {"name":".rela.dyn","type":4,"flags":2,"address":0x2000,"offset":0,"size":48}]
  with self.assertRaises(ValueError): self._load(bytes(0x20),secs)
 def test_complete(self):
  data=bytearray(0x40); data[0x20:0x38]=struct.pack("<QQq",0x3000,8,0x2000)
  secs=[{"name":".text","type":1,"flags":6,"address":0x1000,"offset":0,"size":0x20},
        {"name":".rela.dyn","type":4,"flags":2,"address":0x2000,"offset":0x20,"size":24}]
  raw,read,relocs=self._load(bytes(data),secs)
  self.assertEqual(relocs,{0x3000:0x2000}); self.assertEqual(read(0x101c,4),bytes(4))
if __name__=="__main__": unittest.main()
