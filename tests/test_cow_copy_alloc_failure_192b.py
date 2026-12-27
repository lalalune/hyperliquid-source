import importlib,importlib.util,os,sys,types
from pathlib import Path
class _Stub(types.ModuleType):
 def __getattr__(self,k): return object
def _mk(name,attrs):
 _m=_Stub(name)
 for _k,_v in attrs.items():setattr(_m,_k,_v)
 sys.modules[name]=_m;return _m
_mk("artifacts",{"ROOT":Path("/nonexistent"),"check":lambda *a,**k:None,"manifest_item":lambda *a,**k:None})
_mk("elf_index",{"sections":lambda d:[],"unwind_index":lambda d:{}})
_mk("fde_extents",{"fde_extents":lambda d:(None,[],None),"eh_frame_records":lambda d,s:({},{},),"uleb":lambda *a:(0,0)})
_mk("foundation_millis",{"decode_export":lambda *a:None})
_mk("byte_progress",{"load_registry":lambda *a,**k:{}})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('cow_move_helper_12840_115')
def mem():
 b=bytearray(0x1000)
 def wr(a,v): b[a:a+8]=v.to_bytes(8,"little")
 wr(0x108,0x100);wr(0x200,0x220);wr(0x210,0x900);wr(0x220,0x300);wr(0x230,0x910)
 return b
class Alloc:
 def __init__(self,addrs): self.addrs=list(addrs);self.freed=[]
 def alloc(self,size):
  if not self.addrs: raise RuntimeError("oom")
  return self.addrs.pop(0)
 def free(self,addr,size): self.freed.append((addr,size))
class T(unittest.TestCase):
 def test_bad(self):
  alloc=Alloc([0x400])
  with self.assertRaises(RuntimeError):
   m.list_copy_range(mem(),0x100,0x100,0x200,0x300,alloc)
  self.assertEqual(alloc.freed,[(0x400,0x18)])
 def test_ok(self):
  b=mem();alloc=Alloc([0x400,0x420])
  m.list_copy_range(b,0x100,0x100,0x200,0x300,alloc)
  self.assertEqual(int.from_bytes(b[0x110:0x118],"little"),2)
  self.assertEqual(alloc.freed,[])

if __name__=='__main__':unittest.main()
