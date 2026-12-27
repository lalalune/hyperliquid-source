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
import abci_binary_context115 as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): m.selected_relocations(_ROW,[_rela()])
  with self.assertRaisesRegex(ValueError,"truncated"): m.historical_location(_ROW,[_rela()])
 def test_complete(self):
  desired=[(0x64e2580,0x348e980),(0x64dfeb0,0x14b7aa0),(0x64e27b0,0x347f020),(0x64e3db8,0x33de700),(0x64e41e0,0x348eca0),(0x64767a8,0x443168)]
  rows=b"".join(struct.pack("<QQq",slot,8,add) for slot,add in desired)
  rows+=struct.pack("<QQq",0x64df508,(1<<32)|6,0)
  dynsym=bytes(24)+struct.pack("<IBBHQQ",1,0,0,0,0,0)
  dynstr=b"\x00memcpy\x00"
  data=rows+dynsym+dynstr
  secs=[_rela(0,len(rows)),_sec(".dynsym",11,len(rows),len(dynsym)),_sec(".dynstr",3,len(rows)+len(dynsym),len(dynstr))]
  out,_=m.selected_relocations(data,secs)
  self.assertEqual(len(out),7)

if __name__=='__main__': unittest.main()
