import importlib.util, struct, sys, types, unittest, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs=None:(None,[])},'freeze_snapshot_115':{'RELATIVE':'x','SHA256':'0'*64,'TARGET':Path('.'),'fixed':lambda *a,**k:None,'render':lambda *a,**k:'','rip_target':lambda *a,**k:0,'direct_calls':lambda *a,**k:[],'read_va':lambda *a,**k:b'','relative_relocations':lambda data:{},'text':lambda data:(0,b'')},'node115_prior_corpus':{}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import node115_lu_opt_groups47_51_53_54_55_leaves as m
def _elf(names):
 shstr=b"\x00"; offs=[]
 for n in names:
  offs.append(len(shstr)); shstr+=n.encode()+b"\x00"
 eh=struct.pack("<I",0); shoff=64; body_off=shoff+64*(len(names)+1); str_off=body_off+len(eh)
 hdr=bytearray(64); struct.pack_into("<Q",hdr,0x28,shoff)
 struct.pack_into("<HHH",hdr,0x3A,64,len(names)+1,len(names))
 out=bytes(hdr)
 for o in offs: out+=struct.pack("<IIQQQQIIQQ",o,1,0,0x1000,body_off,len(eh),0,0,1,0)
 out+=struct.pack("<IIQQQQIIQQ",0,3,0,0,str_off,len(shstr),0,0,1,0)
 return out+eh+shstr
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"one .eh_frame"): m.parse_eh_frame(_elf([".eh_frame",".eh_frame"]))
  with self.assertRaisesRegex(ValueError,"truncated"): m.parse_eh_frame(_elf([".eh_frame"])[:-3])
 def test_complete(self):
  self.assertEqual(m.parse_eh_frame(_elf([".eh_frame"])),[])

if __name__=='__main__': unittest.main()
