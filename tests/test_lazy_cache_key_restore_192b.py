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
m=load('lazy_cache_adapter_548a0_115')
class T(unittest.TestCase):
 def test_bad(self):
  slot=m.CacheSlot();events=[]
  def alloc(size): raise RuntimeError("oom")
  with self.assertRaises(RuntimeError):
   m.cache_ensure(m.Out("o"),slot,1,b"A"*32,[5],None,events,allocate=alloc)
  self.assertEqual(bytes(slot.key),bytes(25))
  self.assertIsNone(slot.record);self.assertEqual(slot.present,0)
 def test_ok(self):
  slot=m.CacheSlot();events=[]
  m.cache_ensure(m.Out("o"),slot,1,b"A"*32,[5],None,events)
  self.assertEqual(bytes(slot.key),b"A"*25);self.assertEqual(slot.present,1)

if __name__=='__main__':unittest.main()
