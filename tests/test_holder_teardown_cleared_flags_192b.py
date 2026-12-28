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
m=load('holder_teardown_511b0_115')
def holder():
 item={"ptr":0x1000,"field10":7,"addr":0x2000,"target_pairs":[]}
 inline={"ptr":0x2010,"field10":0,"addr":0x2000,"target_pairs":[]}
 rec={"inline_items":[dict(inline) for _ in range(8)],"heap_items":[item],
      "inline_count":0,"ptrs_inline":[None]*8,"ptrs_heap":[],"ptr_count":0}
 return {"records":[rec],"phase2_inline":[],"phase2_heap":[],"phase2_count":0,
         "phase3_inline":[],"phase3_heap":[],"phase3_count":0,"tail_scalar":None}
class T(unittest.TestCase):
 def test_bad(self):
  h=holder();first=m.teardown_holder(h)
  self.assertIn(("delete",0x1000,8),first)
  self.assertEqual(m.teardown_holder(h),[])
 def test_ok(self):
  self.assertEqual(m.teardown_holder(m.empty_holder()),[])

if __name__=='__main__':unittest.main()
