import importlib,importlib.util,os,sys,types
from pathlib import Path
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"SHA256":"0"*64,"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b"","frame":lambda *a:None}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{}),("capstone",{})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('xxh3_streaming115')
class T(unittest.TestCase):
 def test_bad(self):
  for a in [True,1.5,-64,float('nan')]:
   with self.assertRaises(ValueError):m.create_state_align(a)
  for a in [(4096,0),(4096,65),(4096,True),(4096,1.5),(True,1),(-4096,1)]:
   with self.assertRaises(ValueError):m.free_state_base(*a)
 def test_ok(self):
  aligned,delta=m.create_state_align(4097);self.assertEqual(m.free_state_base(aligned,delta),4097)
if __name__=='__main__':unittest.main()
