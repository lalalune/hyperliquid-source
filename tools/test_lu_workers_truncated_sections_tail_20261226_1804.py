import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs:(None,[])},'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},'freeze_snapshot_115':{'RELATIVE':'x','SHA256':'0'*64,'TARGET':Path('.'),'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda data:{},'text':lambda data:(0,b'')}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import node115_lu_workers as m
def image(text_size=0x20,rela_size=24):
 # headers at 64 (4 x 64): null, .text, .rela.dyn, .shstrtab; shstr at 320, text at 384, rela at 448
 data=bytearray(512)
 struct.pack_into("<Q",data,0x28,64); struct.pack_into("<HHH",data,0x3A,64,4,3)
 names=b"\0.text\0.rela.dyn\0.shstrtab\0"
 data[320:320+len(names)]=names
 def hdr(i,name,typ,addr,off,size):
  struct.pack_into("<IIQQQQ",data,64+i*64,name,typ,0,addr,off,size)
 hdr(1,1,1,0x1000,384,text_size); hdr(2,7,4,0,448,rela_size); hdr(3,17,3,0,320,len(names))
 struct.pack_into("<QQq",data,448,0x3000,8,0x63c19a0)
 return bytes(data)
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): m.census(image(text_size=0x100))
  with self.assertRaisesRegex(ValueError,"truncated"): m.census(image(rela_size=25))
  with self.assertRaisesRegex(ValueError,"truncated"): m.census(image(rela_size=48)[:472])
 def test_complete(self):
  e8,e9,lea,got=m.census(image())
  self.assertEqual(got,[("0x3000","0x63c19a0")])
if __name__=="__main__": unittest.main()
