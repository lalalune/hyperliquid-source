import importlib,importlib.util,os,sys,types
from pathlib import Path
class _ToolError(Exception): pass
class _Done(Exception): pass
class _Image:
 file_offset=staticmethod(lambda *a:0); fetch=staticmethod(lambda *a:None)
 fde_of=staticmethod(lambda *a:(0,0)); read_only=staticmethod(lambda *a:True)
class _Dummy: pass
class _Stub(types.ModuleType):
 def __getattr__(self,name): return _Dummy if name[:1].isupper() else 0
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None),"uleb":lambda d,o:(0,1)}),("freeze_snapshot_115",{"RELATIVE":"artifacts/node/115/hl-node","SHA256":"0"*64,"TARGET":Path("/tmp"),"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"frame":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b""}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{"ToolError":_ToolError,"Done":_Done,"U64":(1<<64)-1,"INPUT":0x100000,"STACK":0x200000,"Image":_Image}),("capstone",{}),("weighted_comparison_static",{}),("gas_auction_price",{"to_bits":lambda v:0}),("decimal_from_f64_115",{"spec_kernel":lambda *a:None})]:
 _m=_Stub(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

import unittest
import struct
m=load('staking_validator_nested_key115')
class T(unittest.TestCase):
    def loc(self,path):
        raw=path.encode(); blob=bytearray(256); blob[100:100+len(raw)]=raw
        struct.pack_into('<QII',blob,8,len(raw),7,3)
        img=m.Image.__new__(m.Image); img.blob=bytes(blob); img.offset=lambda va: va
        return img.location(0,{0:100})
    def test_normal(self):
        self.assertEqual(self.loc('/build/library/std/src/x.rs'),('library/std/src/x.rs',7,3))
        self.assertEqual(self.loc('/build/l1/src/state.rs'),('l1/src/state.rs',7,3))
    def test_repeated_marker_keeps_below_first_root(self):
        self.assertEqual(self.loc('/build/l1/src/l1/state.rs'),('l1/src/l1/state.rs',7,3))
        self.assertEqual(self.loc('/build/library/x/l1/y.rs'),('library/x/l1/y.rs',7,3))
