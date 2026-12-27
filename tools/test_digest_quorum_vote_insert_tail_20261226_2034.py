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
import digest_quorum_vote_insert_115 as m
class Tail(unittest.TestCase):
 def _secs(self,rows):
  sys.modules['elf_index'].sections=lambda d:rows
 def test_truncated(self):
  self._secs([{"name":".rela.dyn","type":4,"offset":0,"size":48}])
  with self.assertRaisesRegex(ValueError,"truncated"): m.relocations(bytes(24))
  dup=struct.pack("<QQq",0x1000,8,0x2000)+struct.pack("<QQq",0x1000,8,0x3000)
  self._secs([{"name":".rela.dyn","type":4,"offset":0,"size":len(dup)}])
  with self.assertRaisesRegex(ValueError,"duplicate"): m.relocations(dup)
  self._secs([{"name":".rela.dyn","type":4,"offset":0,"size":25}])
  with self.assertRaisesRegex(ValueError,"truncated"): m.relocations(bytes(25))
 def test_complete(self):
  row=struct.pack("<QQq",0x1000,8,0x2000)
  self._secs([{"name":".rela.dyn","type":4,"offset":0,"size":24}])
  self.assertEqual(m.relocations(row),{0x1000:0x2000})

if __name__=='__main__': unittest.main()
