import importlib,importlib.util,os,sys,types
from pathlib import Path
class _TE(Exception):pass
class _Stub(types.ModuleType):
 def __getattr__(self,k):
  if k=="BINARY":raise AttributeError(k)
  return 0x100000 if k.isupper() else object
def _mk(name,attrs):
 _m=_Stub(name)
 for _k,_v in attrs.items():setattr(_m,_k,_v)
 sys.modules[name]=_m;return _m
_base=_mk("re007_margin_mode_codec_115",{"Reject":_TE,"SHA115":"x","NAMES":(b"a",b"b"),"MASK":(1<<64)-1,"IN_BASE":1,"OUT_BASE":2,"DATA_BASE":3,"OWNED_BASE":4,"STACK_TOP":5,"RETURN_SENTINEL":6,"CLOBBER":7,"Image":object,"Machine":object})
_mk("elf_index",{"sections":lambda d:[]})
_mk("fde_extents",{"fde_extents":lambda d:(None,[],None),"eh_frame_records":lambda d,s:({},{})})
_jr=_mk("re007_json_identifier_reader_115",{"base":_base,"Reject":_TE,"DATA_BASE":3,"OWNED_BASE":4,"IN_BASE":1,"OUT_BASE":2,"SENT":0,"ERR_CODE":1,"ERR_INV":2,"ERR_STR":3,"FIN":4,"STR_ERR":{},"WS_MASK":0,"decode":lambda *a:None,"stub_parse":lambda *a:None,"stub_code":lambda *a:None,"stub_finish":lambda *a:None,"stub_invalid":lambda *a:None,"Spec":object})
_mk("bridge_event_name_codec_115",{"SHA115":"x","NAMES":(b"a",),"TARGET":Path("/nonexistent"),"VISITORS":((0,),),"Image":object})
_mk("re16_state_materialize115",{"SHA256":"x","ToolError":_TE,"Boundary":_TE,"Image":object,"Stream":object,"fail":lambda m:(_ for _ in ()).throw(ValueError(m)),"Machine":object})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('node_runtime_cli_validators_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):m.model_wrapper('u64',b'1',0,True,b'bad','false')
  with self.assertRaises(ValueError):m.model_wrapper('u64',b'1',0,1,b'bad',False)
  with self.assertRaises(ValueError):m.model_wrapper('u64',b'1',-1,False,b'',False)
 def test_ok(self):
  self.assertEqual(m.model_wrapper('u64',b'1',24,False,b'',False)[0],('ok',))
  self.assertIsNone(m.model_wrapper('u64',b'x',0,True,b'bad',True))

if __name__=='__main__':unittest.main()
