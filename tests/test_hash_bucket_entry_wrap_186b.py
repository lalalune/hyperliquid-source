import importlib,importlib.util,os,sys,types
from pathlib import Path
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("foundation_millis",{"decode_export":lambda *a:None}),("evm_amount_scale",{"MASK":(1<<64)-1}),("priority_prefix_static",{})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('hash_bucket_projection_115')
class T(unittest.TestCase):
 def test_bad(self):
  for a in [(2**64-56,2**64-1,112),(2**64-1,0,56),(2**64-112,0,168)]:
   with self.assertRaises(ValueError):m.entry_address(*a)
 def test_ok(self):
  self.assertEqual(m.entry_address(0x1000,2**64-1,112),0x1000+56)
  self.assertEqual(m.entry_address(2**64-112,2**64-1,112),2**64-56)
if __name__=='__main__':unittest.main()
