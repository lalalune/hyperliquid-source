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

m=load('decimal_scaled_u64')
class T(unittest.TestCase):
 def test_fetched_insn_is_a_copy(self):
  img=m.Image.__new__(m.Image)
  img.cache={0x1000:m.Insn(0x1000,0,3,'mov',0,None,None,False,0)}
  img.text_va=0x1000; img.text_size=0x100
  first=img.fetch(0x1000); first.size=99
  self.assertEqual(img.fetch(0x1000).size,3)
if __name__=='__main__': unittest.main()
