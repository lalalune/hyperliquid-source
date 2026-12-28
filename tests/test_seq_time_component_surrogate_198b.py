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
class _Insn:
 def __init__(s,address,size): s.address=address; s.size=size
class _Cs:
 def __init__(s,*a): pass
 def disasm(s,body,start): return [_Insn(start+i,1) for i in range(len(body))]
_mk("capstone",{"Cs":_Cs,"CS_ARCH_X86":1,"CS_MODE_64":2})
class _PE:
 def __init__(s,pattern,sub_patterns=None,flag=1): s.pattern=pattern; s.sub_patterns=sub_patterns or []
 def matches(s,name): return name==s.pattern or (bool(s.sub_patterns) and name.startswith(s.pattern))
_mk("registry_create_115",{"PatternEntry":_PE})
_mk("decimal_scaled_u64",{"Machine":type("Machine",(),{}),"ToolError":type("ToolError",(Exception,),{}),"Done":type("Done",(Exception,),{}),"Image":type("Image",(),{}),"U64":(1<<64)-1,"INPUT":0x100000,"STACK":0x200000,"RETURN_MARK":0xdead,"CALLER_SAVED":(),"R":(),"RAX":0,"RCX":1,"RDI":2,"RDX":3,"RSI":4,"RSP":5,"fail":lambda *a:None})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('seq_time_entry_insert_55670_115')
class T(unittest.TestCase):
 def _run(self,component,byte):
  holder=m.Holder(m.Node(1),m.RESOLVER_SLOT,7,component=component)
  events=[]
  return m.insert(holder,lambda node:(None,3),lambda h:0,lambda *a:byte,events),events
 def test_bad(self):
  with self.assertRaises(ValueError): self._run('bad\ud800',0)
 def test_ok(self):
  out,events=self._run('db',0)
  self.assertEqual(out,0); self.assertTrue(any(e[0]=='log' for e in events))
  out,events=self._run('bad\ud800',1)
  self.assertEqual(out,1); self.assertFalse(any(e[0]=='log' for e in events))

if __name__=='__main__':unittest.main()
