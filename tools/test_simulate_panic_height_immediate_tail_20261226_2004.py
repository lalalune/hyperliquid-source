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
import simulate_panic_height_115 as m
class Tail(unittest.TestCase):
 def test_tail(self):
  disp=0x11223344; needle=struct.pack("<I",disp)
  m.text=lambda d:(0x1000,bytes([0x80,0xba])+needle)
  self.assertEqual(m.immediate_compares(b"x",disp),{})
  # SIB rsp base at offset 0; trailing 0x41 must not become a phantom REX.B
  code=bytes([0x80,0xbc,0x24])+needle+bytes([0x07,0x41])
  m.text=lambda d:(0x1000,code)
  self.assertEqual(m.immediate_compares(b"x",disp),{})
 def test_complete(self):
  disp=0x11223344; needle=struct.pack("<I",disp)
  m.text=lambda d:(0x1000,bytes([0x80,0xba])+needle+bytes([0x07]))
  self.assertEqual(m.immediate_compares(b"x",disp),{"0x7":1})
  code=bytes([0x41,0x80,0xbc,0x24])+needle+bytes([0x09])
  m.text=lambda d:(0x1000,code)
  self.assertEqual(m.immediate_compares(b"x",disp),{"0x9":1})

if __name__=='__main__': unittest.main()
