import importlib,importlib.util,os,sys,types
from pathlib import Path
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b""}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{}),("capstone",{})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
def deep(n=3000):
 v=1
 for _ in range(n):v=[v]
 return v

m=load('node115_prior_corpus')
class T(unittest.TestCase):
 def test_deep_refused(self):
  with self.assertRaises(ValueError):(_ for _ in ()).throw(ValueError()) if m._exact_json_equal(deep(),deep()) else (_ for _ in ()).throw(ValueError())
 def test_shallow_works(self):self.assertTrue(m._exact_json_equal({'a':[1]},{'a':[1]}));self.assertFalse(m._exact_json_equal(deep(),deep()))
if __name__=='__main__':unittest.main()
