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

m=load('list_copy_insert_12320_115')
def mem_with(chain):
 mem={}
 def store(addr,val):
  for i in range(8): mem[addr+i]=(val>>(8*i))&0xFF
 for addr,nxt,payload in chain:
  store(addr,nxt); store(addr+0x10,payload)
 return mem
class T(unittest.TestCase):
 def test_duplicate_alloc_refuses(self):
  mem=mem_with([(0x1000,0x2000,11),(0x2000,0x3000,22)])
  frees=[]; transfers=[]
  with self.assertRaises(m.ListCopyInsertError):
   m.list_copy_insert(mem,lambda size:0x9000,
    lambda a,s:frees.append((a,s)),lambda n,p:None,
    lambda *a:transfers.append(a),0x5000,0x5000,0x1000,0x3000)
  self.assertEqual(frees,[(0x9000,0x18)]); self.assertEqual(transfers,[])
  mem=mem_with([(0x1000,0x2000,11),(0x2000,0x3000,22)])
  addrs=iter([0x9000,0x9100]); transfers=[]
  m.list_copy_insert(mem,lambda size:next(addrs),
   lambda a,s:None,lambda n,p:None,
   lambda *a:transfers.append(a),0x5000,0x5000,0x1000,0x3000)
  self.assertEqual(len(transfers),1)
  size=sum(mem.get(0x5010+i,0)<<(8*i) for i in range(8))
  self.assertEqual(size,2)
if __name__=='__main__': unittest.main()
