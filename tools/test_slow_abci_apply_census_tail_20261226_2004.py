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
import slow_abci_apply_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.text=lambda d:(0x1000,bytes(8))
  fdes=[{"start":0x1000,"end":0x1010}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.census(b"x",fdes,[0x1000])
  with self.assertRaisesRegex(ValueError,"truncated"): m.slot_calls_in(b"x",fdes,0x1000)
 def test_complete_and_tail(self):
  code=bytes([0xf2,0x0f,0x10,0x05])+bytes(4)+bytes([0xf2,0x0f,0x10,0x05])
  m.text=lambda d:(0x1000,code)
  out=m.census(b"x",[{"start":0x1000,"end":0x1000+len(code)}],[0x1000])
  self.assertEqual(out["0x1000"]["f64_rip_loads"],1)

if __name__=='__main__': unittest.main()
