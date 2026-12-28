import importlib,importlib.util,os,sys,types
from pathlib import Path
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"RELATIVE":"artifacts/node/115/hl-node","SHA256":"0"*64,"TARGET":Path("/tmp"),"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"frame":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b""}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{}),("capstone",{})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
def dag(n=17):
 v=1
 for _ in range(n):v=[v,v]
 return v

m=load('proportional_share_115')
import math
class T(unittest.TestCase):
 def test_negative_and_nan_refused(self):
  self.assertEqual(m._trunc_double_to_u64(1.9),1)
  self.assertEqual(m._trunc_double_to_u64(float(1<<63)),1<<63)
  with self.assertRaises(ValueError): m._trunc_double_to_u64(-1.5)
  with self.assertRaises(ValueError): m._trunc_double_to_u64(math.nan)
if __name__=='__main__': unittest.main()
