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
import re010_cvalidator_unregister_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  secs=[{"name":".rela.dyn","type":4,"offset":0,"size":48}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.find_relocations(bytes(24),secs)
  secs=[{"name":".dynsym","type":11,"offset":0,"size":48},{"name":".dynstr","type":3,"offset":48,"size":8}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.dynamic_symbol(bytes(8),secs,1)
  secs=[{"name":".dynsym","type":11,"offset":0,"size":24},{"name":".dynstr","type":3,"offset":24,"size":64}]
  with self.assertRaisesRegex(ValueError,"outside dynstr"): m.dynamic_symbol(struct.pack("<I",1)+bytes(20)+b"\x00memcpy\x00",secs,0)
 def test_complete(self):
  secs=[{"name":".dynsym","type":11,"offset":0,"size":24},{"name":".dynstr","type":3,"offset":24,"size":8}]
  data=struct.pack("<I",1)+bytes(20)+b"\x00memcpy\x00"
  self.assertEqual(m.dynamic_symbol(data,secs,0),"memcpy")

if __name__=='__main__': unittest.main()
