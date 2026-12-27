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
import locus_uar_115 as m
class Tail(unittest.TestCase):
 def body(self):
  return b"".join(struct.pack("<QQq",off,8,tgt) for off,tgt in m.RELOCS.items())
 def test_truncated(self):
  body=self.body()
  m.sections=lambda data:[{"name":".rela.dyn","type":4,"offset":0,"size":len(body)+24}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.relocations(body)
 def test_complete(self):
  body=self.body()
  m.sections=lambda data:[{"name":".rela.dyn","type":4,"offset":0,"size":len(body)}]
  self.assertEqual(len(m.relocations(body)),len(m.RELOCS))
if __name__=="__main__": unittest.main()
