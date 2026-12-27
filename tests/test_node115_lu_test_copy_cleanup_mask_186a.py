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

import tempfile,stat
m=load('node115_lu_test_copy')
class T(unittest.TestCase):
 def test_cleanup_does_not_mask_original(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); (root/'verifier.py').write_text('x')
   pkt=root/'packet'; sub=pkt/'sub'; sub.mkdir(parents=True)
   (sub/'f.txt').write_text('x'); (sub/'f.txt').chmod(0o444); sub.chmod(0o555)
   try:
    with self.assertRaises(FileNotFoundError):
     m.packet_copy(root,'packet','verifier.py','t1')
   finally:
    sub.chmod(0o755); (sub/'f.txt').chmod(0o644)
if __name__=='__main__': unittest.main()
