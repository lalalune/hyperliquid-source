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
import neighbor_statics as m
def image(rela_size):
 data=bytearray(256)
 struct.pack_into("<Q",data,40,64); struct.pack_into("<HH",data,58,64,2)
 # header 1 at 128: type=4 rela, offset=192, size=rela_size, link=0, entsize=24
 struct.pack_into("<IIQQQQIIQQ",data,128,0,4,0,0,192,rela_size,0,0,8,24)
 struct.pack_into("<QQq",data,192,0x1000,8,0x2000)
 return bytes(data)
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): m.relocations(image(25))
  with self.assertRaisesRegex(ValueError,"truncated"): m.relocations(image(48)[:216])
  m.sections=lambda data:[{"name":".text","address":0x1000,"offset":0,"size":0x40}]
  with self.assertRaisesRegex(ValueError,"truncated"): m.text_census(bytes(0x20),{})
  m.sections=lambda data:[{"name":".data","type":1,"flags":2,"address":0x1000,"offset":0,"size":32}]
  rel={"map":{c:{"type":8,"addend":0x1000} for c in m.CELLS}}
  with self.assertRaisesRegex(ValueError,"truncated"): m.data_census(bytes(16),rel)
 def test_complete(self):
  out=m.relocations(image(24))
  self.assertEqual(out["counts"]["total"],1); self.assertEqual(out["map"][0x1000]["addend"],0x2000)
  m.sections=lambda data:[{"name":".data","type":1,"flags":2,"address":0x1000,"offset":0,"size":16}]
  rel={"map":{c:{"type":8,"addend":0x1000} for c in m.CELLS},"counts":{}}
  self.assertEqual(m.data_census(bytes(16),rel)["raw_qwords_naming_cells"],[])
if __name__=="__main__": unittest.main()
