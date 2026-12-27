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
import parent_mode_bytes_115 as m
def _img(rows):
 sym=struct.pack("<I",1)+bytes(20); return rows+sym+b"\x00foo\x00"
def _secs(nrela,extra=()):
 return lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":nrela},{"name":".dynsym","type":11,"offset":nrela,"size":24},{"name":".dynstr","type":3,"offset":nrela+24,"size":5}]+list(extra)
class Tail(unittest.TestCase):
 def test_truncated(self):
  row=struct.pack("<QQq",0x1000,(0<<32)|6,0)
  m.sections=_secs(48)
  with self.assertRaisesRegex(ValueError,"truncated"): m.dynsym_name(_img(row),0x1000)
  dup=row+struct.pack("<QQq",0x1000,(0<<32)|6,0)
  m.sections=_secs(len(dup))
  with self.assertRaisesRegex(ValueError,"duplicate"): m.dynsym_name(_img(dup),0x1000)
  m.sections=_secs(24,[{"name":".dynsym","type":11,"offset":0,"size":24}])
  with self.assertRaisesRegex(ValueError,"one .dynsym"): m.dynsym_name(_img(row),0x1000)
 def test_complete(self):
  row=struct.pack("<QQq",0x1000,(0<<32)|6,0)
  m.sections=_secs(24)
  self.assertEqual(m.dynsym_name(_img(row),0x1000),"foo")

if __name__=='__main__': unittest.main()
