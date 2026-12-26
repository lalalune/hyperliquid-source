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
import abci_result_sort115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  secs=[_rela(),_sec(".dynsym",11,48,24),_sec(".dynstr",3,72,1)]
  with self.assertRaisesRegex(ValueError,"truncated"): m.parse_relocations(_ROW,secs,{0x1000:(8,0,0x2000,"")})
 def test_complete(self):
  secs=[_rela(0,24),_sec(".dynsym",11,24,24),_sec(".dynstr",3,48,1)]
  out=m.parse_relocations(_ROW+bytes(24)+b"\x00",secs,{0x1000:(8,0,0x2000,"")})
  self.assertEqual(out[0]["slot"],0x1000)

if __name__=='__main__': unittest.main()
