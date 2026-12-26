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
import wake_vtable_callmut_static as m
def elf(phnum=0,shnum=0,phoff=64,shoff=64,extra=0):
 b=bytearray(64+extra); struct.pack_into('<Q',b,0x20,phoff); struct.pack_into('<HH',b,0x36,56,phnum)
 struct.pack_into('<Q',b,0x28,shoff); struct.pack_into('<HHH',b,0x3a,64,shnum,0); return bytes(b)
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): m.Elf(bytes(32))
  with self.assertRaisesRegex(ValueError,"truncated"): m.Elf(elf(phnum=2,extra=56))
  with self.assertRaisesRegex(ValueError,"truncated"): m.Elf(elf(shnum=2,extra=64))
if __name__=='__main__': unittest.main()
