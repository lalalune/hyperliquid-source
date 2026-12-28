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

m=load('keyed_lookup_finalize_52660_115')
class T(unittest.TestCase):
    def _node(self):
        node=m.Node(m.Key(m.TreeNode(15))); node.fields={m.OUT1_OFFSET:99}; return node
    def test_pin(self):
        node=self._node(); hooks=m.RecordingHooks()
        self.assertEqual(m.finalize_6c680(node,10,20,hooks),1)
        self.assertEqual(node.fields,{m.OUT1_OFFSET:15,m.FLAG_OFFSET:1})
        self.assertEqual([e[0] for e in hooks.events],['aux_lookup','payload','aux_release'])
    def test_defect(self):
        node=self._node(); events=[]
        class Hooks:
            def aux_lookup(self,*a): events.append('aux')
            def aux_release(self,aux): events.append('release')
            def payload(self,n,c): raise RuntimeError('boom')
        with self.assertRaises(RuntimeError): m.finalize_6c680(node,10,20,Hooks())
        self.assertEqual(node.fields,{m.OUT1_OFFSET:99})
        self.assertEqual(events,['aux','release'])
