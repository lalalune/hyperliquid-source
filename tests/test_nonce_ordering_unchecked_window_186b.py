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
m=load('nonce_ordering_static')
class T(unittest.TestCase):
 def test_bad(self):
  for phys in [[2**64],[-1],[True]]:
   with self.assertRaises(ValueError):m.ordered((0x72,0x72),phys,0,1)
 def test_ok(self):
  self.assertTrue(m.ordered((0x72,0x72),[1,2,3],0,3))
  self.assertFalse(m.ordered((0x72,0x72),[3,2,1],0,3))
if __name__=='__main__':unittest.main()
