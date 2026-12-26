import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'eh_frame_records':lambda data,secs=None:([],[])},'freeze_snapshot_115':{},'numpy':{},'capstone':{'Cs':object,'CS_ARCH_X86':0,'CS_MODE_64':0,'CS_GRP_CALL':0,'CS_GRP_JUMP':0},'capstone.x86_const':{'X86_OP_IMM':0,'X86_OP_MEM':0,'X86_REG_RIP':0}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_a in _STUBS.items():
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _a.items()]; sys.modules[_n]=_m
import wake_vtable_callmut_static as m
def _elf(text_size=4,rela=b"",dup_text=False,seg_filesz=0x1000):
 shstr=b"\x00.text\x00.rela.dyn\x00.eh_frame_hdr\x00.shstrtab\x00"
 names={".text":1,".rela.dyn":7,".eh_frame_hdr":17,".shstrtab":31}
 hdr=bytes([1,0x1b,3,0x3b])+struct.pack("<iI",0,0)
 secs=[(0,0,0,0,0,0), (names[".text"],1,0x4000,600,text_size,0),
       (names[".rela.dyn"],4,0x5000,620,len(rela),24),
       (names[".eh_frame_hdr"],1,0x6000,700,len(hdr),0)]
 if dup_text: secs.append((names[".text"],1,0x7000,604,4,0))
 secs.append((names[".shstrtab"],3,0,720,len(shstr),0))
 data=bytearray(1024); phoff=64; shoff=128
 struct.pack_into("<Q",data,0x20,phoff); struct.pack_into("<HH",data,0x36,56,1)
 struct.pack_into("<IIQQQQQQ",data,phoff,1,5,0,0x1000,0x1000,seg_filesz,seg_filesz,0x1000)
 struct.pack_into("<Q",data,0x28,shoff); struct.pack_into("<HHH",data,0x3a,64,len(secs),len(secs)-1)
 for i,(nm,typ,addr,off,size,entsize) in enumerate(secs):
  struct.pack_into("<IIQQQQIIQQ",data,shoff+i*64,nm,typ,0,addr,off,size,0,0,8,entsize)
 data[600:604]=b"abcd"; data[620:620+len(rela)]=rela; data[700:700+len(hdr)]=hdr; data[720:720+len(shstr)]=shstr
 return bytes(data)
class Tail(unittest.TestCase):
 def test_tails(self):
  row=struct.pack("<QQq",0x1000,8,0x2000)
  self.assertEqual(m.Elf(_elf(rela=row)).rela,{0x1000:(8,0x2000,0)})
  with self.assertRaisesRegex(ValueError,"duplicate"): m.Elf(_elf(dup_text=True))
  with self.assertRaisesRegex(ValueError,"duplicate"): m.Elf(_elf(rela=row+row))
  with self.assertRaisesRegex(ValueError,"truncated"): m.Elf(_elf(rela=row+b"\x00"))
  elf=m.Elf(_elf(text_size=0x400))
  with self.assertRaisesRegex(ValueError,"truncated"): elf.text()
  with self.assertRaisesRegex(ValueError,"truncated"): elf.read(0x1000,0x800)

if __name__=='__main__': unittest.main()
