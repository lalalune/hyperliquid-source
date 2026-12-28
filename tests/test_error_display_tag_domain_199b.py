import importlib,importlib.util,os,sys,types
from pathlib import Path
class _Stub(types.ModuleType):
 def __getattr__(self,k): return object
def _mk(name,attrs):
 _m=_Stub(name)
 for _k,_v in attrs.items():setattr(_m,_k,_v)
 sys.modules[name]=_m;return _m
_mk("artifacts",{"ROOT":Path("/nonexistent"),"check":lambda *a,**k:None,"manifest_item":lambda *a,**k:None})
_mk("elf_index",{"sections":lambda d:[],"unwind_index":lambda d:(None,[])})
_mk("fde_extents",{"fde_extents":lambda d:(None,[],None),"eh_frame_records":lambda d,s:({},{},),"uleb":lambda *a:(0,0)})
_mk("freeze_snapshot_115",{"read_va":lambda *a:b"","fixed":lambda *a:None,"rip_target":lambda *a:0,"relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"text":lambda d:(0,b"")})
class _Cls: pass
_mk("bridge_event_name_codec_115",{"TARGET":"t","SHA115":"s","Reject":type("Reject",(Exception,),{}),"Insn":_Cls,"u64":lambda x:x&((1<<64)-1),"sx":lambda v,b:v,"MASK":(1<<64)-1,"STACK_TOP":0x7fff0000,"RETURN_SENTINEL":0xdead,"CLOBBER":0,"Machine":_Cls,"Image":_Cls,"decode":lambda *a:None,"linear":lambda *a:[]})
_mk("bole_rate115",{"EvidenceError":type("EvidenceError",(Exception,),{}),"Halt":type("Halt",(Exception,),{}),"Panicked":type("Panicked",(Exception,),{}),"HEAP_BASE":0x1000000,"Machine":_Cls,"Insn":_Cls,"R8":8,"RCX":1,"RDI":7,"RDX":2,"RSI":6,"RAX":0,"STACK_TOP":0x7fff0000,"STACK_SIZE":0x10000,"POISON":0,"SHA256":"s","decode":lambda *a:None,"decode_range":lambda *a:None,"load_image":lambda *a:None})
_mk("re16_state_materialize115",{"BINARY":"b","SHA256":"s","ToolError":type("ToolError",(Exception,),{}),"fail":lambda *a:None,"M64":(1<<64)-1})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('action_wire_error_display_115')
class _Img:
 def read(self,va,n): return b'boom'[:n]
class T(unittest.TestCase):
 def test_bad(self):
  rows=[(0,0,'S',0x1000,4)]*m.SLOTS
  for tag in (True,1.5,-1,m.SLOTS,'0'):
   with self.assertRaises(ValueError): m.display_segments(_Img(),rows,tag)
 def test_ok(self):
  rows=[(0,0,'S',0x1000,4)]*m.SLOTS
  self.assertEqual(m.display_segments(_Img(),rows,0),[('text',b'boom')])
  self.assertEqual(m.display_text(_Img(),rows,0),b'boom')

if __name__=='__main__':unittest.main()
