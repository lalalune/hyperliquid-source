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
_mk("freeze_snapshot_115",{"read_va":lambda *a:b"","fixed":lambda *a:None,"rip_target":lambda *a:0,"relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"text":lambda d:(0,b"")})
_mk("foundation_millis",{"decode_export":lambda *a:None})
_mk("decimal_scaled_u64",{"Machine":type("Machine",(),{}),"ToolError":type("ToolError",(Exception,),{}),"Done":type("Done",(Exception,),{}),"Image":type("Image",(),{}),"U64":(1<<64)-1,"INPUT":0x100000,"STACK":0x200000,"RETURN_MARK":0xdead})
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('risk_outcome_kind_codec_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.recon_classify('Question')
  with self.assertRaises(ValueError): m.lossy('Question')
  with self.assertRaises(ValueError): m.recon_visitor('bogus','tagged',m.NAMES[0])
  with self.assertRaises(ValueError): m.recon_visitor('str','bogus',m.NAMES[0])
  with self.assertRaises(ValueError): m.recon_visitor('str','result',m.NAMES[0],classify=lambda t,n:99)
 def test_ok(self):
  self.assertEqual(m.recon_visitor('str','result',m.NAMES[1]),('ok',1,None,False))
  self.assertEqual(m.recon_visitor('bytes','tagged',m.NAMES[1]),('ok',0x109,None,False))
  self.assertEqual(m.recon_visitor('str','result',b'Nope'),('err',None,b'Nope',False))

if __name__=='__main__':unittest.main()
