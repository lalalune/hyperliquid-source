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
import xxh64_streaming115 as m
SECS={'.text':{'name':'.text','type':1,'flags':2,'address':0x1000,'offset':0,'size':0x40}}
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): m.body_hash(bytes(8),SECS,0x1000,0x1010)
  with self.assertRaisesRegex(ValueError,"truncated"): m._u64(bytes(4),0)
  with self.assertRaisesRegex(ValueError,"truncated"): m._call_target(bytes(2),SECS,0x1000)
 def test_complete(self):
  data=bytes(range(64))
  self.assertEqual(m.body_hash(data,SECS,0x1000,0x1010),hashlib.sha256(data[:16]).hexdigest())
if __name__=='__main__': unittest.main()
