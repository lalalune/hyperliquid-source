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
_mk("fde_extents",{"fde_extents":lambda d:(None,[],None),"eh_frame_records":lambda d,s=():({},{},),"uleb":lambda *a:(0,0)})
_mk("foundation_millis",{"decode_export":lambda *a:None,"require":lambda c,m="":(_ for _ in ()).throw(ValueError(m)) if not c else None})
_mk("capstone",{"Cs":object,"CS_ARCH_X86":0,"CS_MODE_64":0,"CS_GRP_JUMP":0})
_mk("capstone.x86",{"X86_OP_IMM":0,"X86_OP_MEM":0,"X86_REG_RIP":0})
_mk("capstone.x86_const",{"X86_OP_IMM":0,"X86_OP_MEM":0,"X86_REG_RIP":0})
_mk("gnu_binutils",{"validated_banner":lambda *a:None})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('priority_prefix_static')
class T(unittest.TestCase):
 def test_bad(self):
  m.sections=lambda d:[{'type':1,'address':0x1000,'size':0x100,'offset':0}]
  with self.assertRaises(ValueError): m.read(b'A'*256,0x1000,-1)
  with self.assertRaises(ValueError): m.read(b'A'*256,-1,4)
 def test_ok(self):
  m.sections=lambda d:[{'type':1,'address':0x1000,'size':0x100,'offset':0}]
  self.assertEqual(m.read(b'A'*256,0x1000,4),(0,b'AAAA'))
