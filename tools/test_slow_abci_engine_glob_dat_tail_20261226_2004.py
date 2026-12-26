import importlib.util, struct, sys, types, unittest, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},'elf_index':{'sections':lambda data:[],'unwind_index':lambda data:([],[])},'fde_extents':{'fde_extents':lambda data:(None,[],None),'eh_frame_records':lambda data,secs=None:(None,[])},'foundation_millis':{'decode_export':lambda *a,**k:None,'require':lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None},'freeze_snapshot_115':{'RELATIVE':'x','SHA256':'0'*64,'TARGET':Path('.'),'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda data:{},'text':lambda data:(0,b'')}}
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 try: _found=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _found=None
 if _found is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import slow_abci_engine_115 as m
def image(rows,syms=b"",strs=b"\x00memcpy\x00"):
 data=rows+syms+strs
 secs=[{"name":".rela.dyn","type":4,"offset":0,"size":len(rows)},
       {"name":".dynsym","type":11,"offset":len(rows),"size":len(syms)},
       {"name":".dynstr","type":3,"offset":len(rows)+len(syms),"size":len(strs)}]
 sys.modules['elf_index'].sections=lambda d:secs
 return data
class Tail(unittest.TestCase):
 def test_truncated(self):
  row=struct.pack("<QQq",0x1000,(1<<32)|6,0)
  image(row*2); 
  with self.assertRaisesRegex(ValueError,"truncated"): m.glob_dat_symbol(row,0x1000)
  image(row+row,struct.pack("<I",1)+bytes(20))
  with self.assertRaisesRegex(ValueError,"duplicate"): m.glob_dat_symbol(row+row+struct.pack("<I",1)+bytes(20)+b"\x00memcpy\x00",0x1000)
  bad=struct.pack("<QQq",0x1000,(9<<32)|6,0)
  data=image(bad,struct.pack("<I",1)+bytes(20))
  with self.assertRaisesRegex(ValueError,"outside .dynsym"): m.glob_dat_symbol(data,0x1000)
  data=image(row,bytes(24)+struct.pack("<I",99)+bytes(20))
  with self.assertRaisesRegex(ValueError,"outside .dynstr"): m.glob_dat_symbol(data,0x1000)
  data=image(row,bytes(24)+struct.pack("<I",1)+bytes(20),b"\x00memcpy")
  with self.assertRaisesRegex(ValueError,"not terminated"): m.glob_dat_symbol(data+b"\x00",0x1000)
 def test_complete(self):
  row=struct.pack("<QQq",0x1000,(1<<32)|6,0)
  syms=bytes(24)+struct.pack("<I",1)+bytes(20)
  data=image(row,syms)
  self.assertEqual(m.glob_dat_symbol(data,0x1000),"memcpy")
  self.assertIsNone(m.glob_dat_symbol(data,0x2000))

if __name__=='__main__': unittest.main()
