import importlib.util, struct, sys, types, unittest, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs=None:(None,[])},'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},'freeze_snapshot_115':{'RELATIVE':'x','SHA256':'0'*64,'TARGET':Path('.'),'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda data:{},'text':lambda data:(0,b'')}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import verify_peer_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":48}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.relative_relocations(bytes(24))
  dup=struct.pack("<QQq",0x1000,8,0x2000)+struct.pack("<QQq",0x1000,8,0x3000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":len(dup)}]
  with self.assertRaisesRegex(ValueError,"duplicate"): m.relative_relocations(dup)
  m.sections=lambda d:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.direct_calls(bytes(0x20),0x2000)
  m.sections=lambda d:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":4},{"name":".text","type":1,"address":0x2000,"offset":4,"size":4}]
  with self.assertRaisesRegex(ValueError,"one .text"): m.direct_calls(bytes(8),0x3000)
  m.sections=lambda d:[{"name":".rodata","type":1,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.read_va(bytes(8),0x1000,16)
 def test_complete(self):
  body=bytearray(0x10); body[0]=0xe8; struct.pack_into("<i",body,1,0x2000-(0x1000+5))
  m.sections=lambda d:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":len(body)}]
  self.assertEqual(m.direct_calls(bytes(body),0x2000),[0x1000])

if __name__=='__main__': unittest.main()
