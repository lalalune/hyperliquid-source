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
m=load('zstd_compress_cache_115')
class T(unittest.TestCase):
 def test_bad(self):
  for a in [(100,True),(100,1.0),(100,float('nan')),(True,1),(100.0,1)]:
   with self.assertRaises(ValueError):m.apply_param({},*a)
  with self.assertRaises(ValueError):m.range_ok(100,float('inf'))
 def test_ok(self):
  p={};self.assertEqual(m.apply_param(p,100,3),3);self.assertEqual(p[0x2C],3)
if __name__=='__main__':unittest.main()
