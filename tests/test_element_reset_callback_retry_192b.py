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
m=load('element_reset_115')
def obj():
 arr=lambda:{"elements":[],"live":0}
 n2={"id":"n2","next":None,"callee_arg":"b"}
 n1={"id":"n1","next":n2,"callee_arg":"a"}
 return {"array_0x80":arr(),"array_0xc8":arr(),"array_0xe0":arr(),
  "field_0xf8":0,"field_0x110":0,"buf_0x08":bytearray(b"x"),
  "buf_0x28":bytearray(b"x"),"buf_0x138":bytearray(b"x"),
  "buf_0x160":bytearray(b"x"),"block_0x48":bytearray(0x38),
  "list_0xa8":{"head":n1}}
class T(unittest.TestCase):
 def test_bad(self):
  o=obj();calls=[]
  def flaky(arg):
   calls.append(arg)
   if arg=="a": raise RuntimeError("boom")
  with self.assertRaises(RuntimeError): m.element_reset(o,flaky)
  out=m.element_reset(o,calls.append)
  self.assertEqual(calls,["a","b"])
  self.assertEqual(out["node_calls"],["b"])
 def test_ok(self):
  out=m.element_reset(obj(),lambda arg:None)
  self.assertEqual(out["node_calls"],["a","b"])

if __name__=='__main__':unittest.main()
