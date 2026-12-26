import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs:(None,[])},'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},'freeze_snapshot_115':{'RELATIVE':'x','SHA256':'0'*64,'TARGET':Path('.'),'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda data:{},'text':lambda data:(0,b'')}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import parent_mode_bytes_115 as m
def setup(rela_size,dynstr_size=8):
 # rela at 0 (one GLOB_DAT record for slot 0x1000, symbol 1), dynsym at 64, dynstr at 128
 data=bytearray(160)
 struct.pack_into("<QQq",data,0,0x1000,(1<<32)|6,0)
 struct.pack_into("<I",data,64+24,1)
 data[128:136]=b"\0bcmp\0\0\0"
 m.sections=lambda data:[{"name":".rela.dyn","type":4,"offset":0,"size":rela_size},
  {"name":".dynsym","type":11,"offset":64,"size":48},
  {"name":".dynstr","type":3,"offset":128,"size":dynstr_size}]
 return bytes(data)
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): m.dynsym_name(setup(192),0x1000)
  with self.assertRaisesRegex(ValueError,"truncated|unterminated"): m.dynsym_name(setup(24,dynstr_size=4),0x1000)
 def test_complete(self):
  self.assertEqual(m.dynsym_name(setup(24),0x1000),"bcmp")
if __name__=="__main__": unittest.main()
