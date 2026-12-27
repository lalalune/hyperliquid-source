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
m=load('objectregistry_lifecycle_115')
class T(unittest.TestCase):
 def test_bad(self):
  reg=m.ObjectRegistry();seen=[]
  def creator(lib,name):
   seen.append(lib);raise RuntimeError("boom")
  with self.assertRaises(RuntimeError): reg.add_library("x",creator)
  self.assertEqual(seen[0].cb.use,1)
 def test_ok(self):
  reg=m.ObjectRegistry();seen=[]
  self.assertEqual(reg.add_library("x",lambda lib,name:seen.append(lib) or 0),0)
  self.assertEqual(seen[0].cb.use,1);self.assertEqual(reg.names,["x"])

if __name__=='__main__':unittest.main()
