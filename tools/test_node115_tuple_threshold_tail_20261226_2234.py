import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'eh_frame_records':lambda data,secs=None:([],[]),'uleb':lambda *a,**k:(0,0)},'freeze_snapshot_115':{},'numpy':{},'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0,'CS_GRP_CALL':0,'CS_GRP_JUMP':0},'capstone.x86_const':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_a in _STUBS.items():
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _a.items()]; sys.modules[_n]=_m
def _sec(name,typ,off,size,addr=0x5000):
 return {"name":name,"type":typ,"flags":2,"address":addr,"offset":off,"size":size}
def _rela(off=0,size=48,addr=0x5000): return _sec(".rela.dyn",4,off,size,addr)
_ROW=struct.pack("<QQq",0x1000,8,0x2000)
import node115_tuple_threshold as m
def _case(rel_size):
 lea=b"\x48\x8d\x3d"+struct.pack("<i",m.LOCATION-(m.SOURCE_LEA+7))
 loc=struct.pack("<QQII",0,19,163,38)
 rela=struct.pack("<QQq",m.LOCATION,8,0x437df7)
 path=b"l1/src/perp_meta.rs"
 data=lea+loc+rela+path
 secs=[_sec(".text",1,0,7,m.SOURCE_LEA),_sec(".rodata",1,7,24,m.LOCATION),
       _rela(31,rel_size),_sec(".rodata2",1,55,19,0x437df7)]
 for s in secs: s["flags"]=6
 fdes=[{"start":m.SOURCE_CALLER,"end":0x2894f94}]
 return m.source_association(data,secs,fdes)
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): _case(48)
 def test_complete(self):
  self.assertEqual(_case(24)["path_display"],"l1/src/perp_meta.rs")

if __name__=='__main__': unittest.main()
