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
m=load('bytewise_comparator115')
class T(unittest.TestCase):
 def test_bad(self):
  for a,b in [(b'b',b'a'),(b'a',b'a'),(b'aa',b'a')]:
   with self.assertRaises(ValueError): m.find_shortest_separator(a,b)
 def test_ok(self):
  sep=m.find_shortest_separator(b'abc',b' abd'.strip())
  self.assertTrue(b'abc'<=sep<b'abd')

if __name__=='__main__':unittest.main()
