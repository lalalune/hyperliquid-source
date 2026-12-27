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
import slow_abci_driver_recv_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.text=lambda d:(m.DRIVER[0],bytes(16))
  with self.assertRaisesRegex(ValueError,"truncated"): m.driver_scan(b"x")
 def test_complete(self):
  body=bytearray(m.DRIVER[1]-m.DRIVER[0]); body[0:4]=bytes([0x88,0x13,0x00,0x00])
  m.text=lambda d:(m.DRIVER[0],bytes(body))
  imm,inc=m.driver_scan(b"x")
  self.assertEqual(imm,[hex(m.DRIVER[0])]); self.assertEqual(inc,[])

if __name__=='__main__': unittest.main()
