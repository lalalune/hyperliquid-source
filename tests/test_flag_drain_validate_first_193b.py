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
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('flag_drain_wait_51ab0_115')
class T(unittest.TestCase):
 def test_bad(self):
  calls=[];routine=m.DrainWait(on_teardown=lambda:calls.append('teardown'))
  holder=m.Holder(flag_drain=True,flag_wait='false')
  with self.assertRaises(ValueError): routine.run(holder)
  self.assertEqual(calls,[]);self.assertEqual(routine.trace,[])
 def test_ok(self):
  calls=[];holder=m.Holder(flag_drain=True,flag_wait=True,watched=object())
  routine=m.DrainWait(on_teardown=lambda:calls.append('teardown'),
   on_wait=lambda:setattr(holder,'watched',None))
  self.assertIsNone(routine.run(holder))
  self.assertEqual(calls,['teardown'])
  self.assertIn(('condvar_wait',m.CONDVAR_OFFSET),routine.trace)

if __name__=='__main__':unittest.main()
