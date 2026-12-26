import importlib.util, struct, sys, types, unittest, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs=None:(None,[])},'freeze_snapshot_115':{'RELATIVE':'x','SHA256':'0'*64,'TARGET':Path('.'),'fixed':lambda *a,**k:None,'render':lambda *a,**k:'','rip_target':lambda *a,**k:0,'direct_calls':lambda *a,**k:[],'read_va':lambda *a,**k:b'','relative_relocations':lambda data:{},'text':lambda data:(0,b'')},'action_prior_key_wrapper_115':{'COPIES':{}},'action_router_115':{'HANDLERS':[],'TARGET':Path('.')}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import abci_box_layouts_115 as m
class Tail(unittest.TestCase):
 def _secs(self,rows):
  sys.modules['elf_index'].sections=lambda d:rows
 def test_truncated(self):
  self._secs([{"name":".text","type":1,"address":0x1000,"size":16},{"name":".text","type":1,"address":0x2000,"size":16},{"name":".rodata","type":1,"address":0x3000,"size":16}])
  with self.assertRaisesRegex(ValueError,"one .text"): m._ranges(b"")
  self._secs([{"name":".text","type":1,"address":0x1000,"size":16}])
  with self.assertRaisesRegex(ValueError,"one .rodata"): m._ranges(b"")
 def test_complete(self):
  self._secs([{"name":".text","type":1,"address":0x1000,"size":16},{"name":".rodata","type":1,"address":0x3000,"size":8}])
  self.assertEqual(m._ranges(b""),{'.text':(0x1000,0x1010),'.rodata':(0x3000,0x3008)})

if __name__=='__main__': unittest.main()
