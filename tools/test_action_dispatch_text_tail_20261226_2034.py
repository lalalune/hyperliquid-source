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
import action_dispatch_shared_admission_115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  text={"address":0x1000,"offset":0,"size":4}
  data=b"\x90\x90\x90\xe8"+struct.pack("<i",0)  # call at 0x1003, disp32 past .text
  with self.assertRaisesRegex(ValueError,"crosses .text tail"): m.verify_call(data,text,0x1003,'direct',0x1008)
  data2=b"\x90\x90\x90\xff\x15"+struct.pack("<i",0)
  with self.assertRaisesRegex(ValueError,"crosses .text tail"): m.verify_call(data2,text,0x1003,'got',0x1009)
  with self.assertRaisesRegex(ValueError,"crosses .text tail"): m.verify_marker(b"\x90\x90\x90\xc6\x0f",text,0x1003,b"\xc6\x0f",'0x0f tag')
 def test_complete(self):
  text={"address":0x1000,"offset":0,"size":8}
  m.verify_call(b"\xe8"+struct.pack("<i",0)+b"\x90\x90\x90",text,0x1000,'direct',0x1005)
  m.verify_marker(b"\xc6\x0f"+bytes(6),text,0x1000,b"\xc6\x0f",'0x0f tag')

if __name__=='__main__': unittest.main()
