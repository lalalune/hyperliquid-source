import importlib,importlib.util,os,sys,types
from pathlib import Path
class _Stub(types.ModuleType):
 def __getattr__(self,k): return object
def _mk(name,attrs):
 _m=_Stub(name)
 for _k,_v in attrs.items():setattr(_m,_k,_v)
 sys.modules[name]=_m;return _m
_mk("artifacts",{"ROOT":Path("/nonexistent"),"check":lambda *a,**k:None,"manifest_item":lambda *a,**k:None})
_mk("elf_index",{"sections":lambda d:[]})
_mk("fde_extents",{"fde_extents":lambda d:(None,[],None),"eh_frame_records":lambda d,s:({},{},),"uleb":lambda *a:(0,0)})
_mk("freeze_snapshot_115",{"read_va":lambda *a:b"","fixed":lambda *a:None,"rip_target":lambda *a:0,"relative_relocations":lambda d:{},"direct_calls":lambda *a:[]})
_mk("output_flags_path_115",{})
_mk("capstone",{"Cs":object,"CS_ARCH_X86":0,"CS_MODE_64":0,"CS_GRP_JUMP":0})
_mk("capstone.x86",{"X86_OP_IMM":0,"X86_OP_MEM":0,"X86_REG_RIP":0})
_mk("find_family_merge_115",{"ParseError":type("ParseError",(Exception,),{})})
_mk("serializer_115",{})
_mk("options_string_parser_115",{"parse":lambda v:(0,"",{})})
_mk("enum_registries_115",{"parse":lambda t,v:{"kSnappyCompression":1}.get(v),"serialize":lambda t,v:None})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('optiontypeinfo_type2122_arm_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.equals_path('a=b',configure_status='ok')
  with self.assertRaises(ValueError):
   m.equals_path('x',slot40_is_empty_stub=False,slot40_status=[])
  with self.assertRaises(ValueError):
   m.equals_path('x',config_byte3=1,prepare_status=42)
 def test_ok(self):
  self.assertEqual(m.equals_path('x'),('ok','empty Status'))
  self.assertEqual(m.equals_path('x',slot40_is_empty_stub=False,
   slot40_status=('error',4,'no')),('error',4,'no'))
  self.assertEqual(m.equals_path('x',config_byte3=1,
   prepare_status=('ok','done')),('ok','done'))

if __name__=='__main__':unittest.main()
