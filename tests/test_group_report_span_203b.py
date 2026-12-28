import importlib,importlib.util,os,sys,types
from pathlib import Path
class _Stub(types.ModuleType):
 def __getattr__(self,k): return object
def _mk(name,attrs):
 _m=_Stub(name)
 for _k,_v in attrs.items():setattr(_m,_k,_v)
 sys.modules[name]=_m;return _m
class _TE(Exception): pass
_mk("artifacts",{"ROOT":Path("/nonexistent"),"check":lambda *a,**k:None,"manifest_item":lambda *a,**k:None})
_mk("elf_index",{"sections":lambda d:[],"unwind_index":lambda d:(None,[]),"expected_unwind_count":lambda *a:0})
_mk("fde_extents",{"fde_extents":lambda d:(None,[],None),"eh_frame_records":lambda d,s=():({},{},),"uleb":lambda *a:(0,0)})
_mk("reproduce",{"load_inventory":lambda *a,**k:None})
_mk("decimal_scaled_u64",{"ToolError":_TE,"INPUT":0x10000,"STACK":0x20000,"RETURN_MARK":0x30000,"U64":(1<<64)-1,"Machine":object,"Done":_TE,"Image":object,"RSI":1,"RDX":2,"RDI":3,"RAX":0,"RSP":4,"RCX":5,"CALLER_SAVED":()})
_mk("optiontypeinfo_maps_115",{"INTEGER_PARSERS":{},"parse_integer":lambda *a:None,"emit_integer":lambda *a:""})
_mk("options_string_parser_115",{"parse":lambda text:(0,None,{})})
_mk("foundation_millis",{"decode_export":lambda *a:None,"require":lambda c,m="":(_ for _ in ()).throw(ValueError(m)) if not c else None})
_mk("capstone",{"Cs":object,"CS_ARCH_X86":0,"CS_MODE_64":0,"CS_GRP_JUMP":0})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('group_report_formatter_115')
class T(unittest.TestCase):
 def test_bad(self):
  obj={'flag_a90':1,'count':1,'af8':0.0,'af0':0,'arr18':[],'max_score':1.0,'bd0':0,'bc8':0,'b38':0}
  with self.assertRaises(ValueError): m.format_group_report(obj,[(0,12)])
  with self.assertRaises(ValueError): m.format_group_report(obj,[(16,8)])
 def test_ok(self):
  obj={'flag_a90':1,'count':1,'af8':0.0,'af0':0,'arr18':[],'max_score':1.0,'bd0':0,'bc8':0,'b38':0};self.assertEqual(m.format_group_report(obj,[(0,16)]),'files[2] max score 1.00')
