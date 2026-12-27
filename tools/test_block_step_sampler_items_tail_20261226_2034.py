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
import block_step_sampler_items_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":48}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.relative_relocations(bytes(24))
  dup=struct.pack("<QQq",0x1000,8,0x2000)+struct.pack("<QQq",0x1000,8,0x3000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":len(dup)}]
  with self.assertRaisesRegex(ValueError,"duplicate"): m.relative_relocations(dup)
  m.sections=lambda d:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.text(bytes(0x20))
  m.sections=lambda d:[{"name":".text","type":1,"address":0x1000,"offset":0,"size":4},{"name":".text","type":1,"address":0x2000,"offset":4,"size":4}]
  with self.assertRaisesRegex(ValueError,"one .text"): m.text(bytes(8))
  m.sections=lambda d:[{"name":".rodata","type":1,"flags":2,"address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.read_va(bytes(8),0x1000,16)
 def test_complete(self):
  row=struct.pack("<QQq",0x1000,8,0x2000)
  m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":24}]
  self.assertEqual(m.relative_relocations(row),{0x1000:0x2000})
  m.sections=lambda d:[{"name":".text","type":1,"address":0x4000,"offset":0,"size":4}]
  self.assertEqual(m.text(b"abcd"),(0x4000,b"abcd"))

if __name__=='__main__': unittest.main()
