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
import pdi_name_lookup115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  secs=[{"name":".rela.dyn","offset":0,"size":48},{"name":".dynsym","offset":0,"size":24}]
  with self.assertRaises(ValueError): m.relocations(bytes(0x20),secs)
  secs=[{"name":".rela.dyn","offset":0,"size":25},{"name":".dynsym","offset":0,"size":24}]
  with self.assertRaises(ValueError): m.relocations(bytes(0x40),secs)
  secs=[{"name":".text","type":1,"flags":6,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaises(ValueError): m.scan_call_sites(bytes(0x20),secs,[])
 def test_complete(self):
  secs=[{"name":".dynstr","type":3,"offset":0,"size":1},{"name":".rela.dyn","type":4,"offset":0,"size":24},{"name":".dynsym","type":11,"offset":0,"size":24}]
  self.assertEqual(m.relocations(struct.pack("<QQq",0x1000,8,0x2000)+bytes(0x28),secs),{0x1000:("relative",0x2000)})
  body=bytearray(0x20); i=len(body)-6; body[i:i+2]=b"\xff\x15"
  struct.pack_into("<i",body,i+2,m.LOOKUP_SLOT-(0x1000+i+6))
  secs=[{"name":".text","type":1,"flags":6,"address":0x1000,"offset":0,"size":len(body)}]
  self.assertEqual(m.scan_call_sites(bytes(body),secs,[]),[(0x1000+i,None)])
if __name__=="__main__": unittest.main()
