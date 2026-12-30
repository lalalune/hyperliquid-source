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

for _n,_a in [("byte_progress",{}),("evm_amount_scale",{"MASK":(1<<64)-1,"Unmodelled":_ToolError}),("priority_prefix_static",{}),("ip_permit_state_static",{}),("re21_tx_admission115",{"BINARY":Path("/tmp"),"SHA256":"0"*64,"ToolError":_ToolError,"fail":lambda *a:(_ for _ in ()).throw(_ToolError(*a)),"M64":(1<<64)-1}),("gossip_rpc_request",{}),("bole_rate115",{"EvidenceError":_ToolError,"Halt":_ToolError,"Panicked":_ToolError,"MASK":{1:0xFF,2:0xFFFF,4:0xFFFFFFFF,8:(1<<64)-1},"RAX":0,"RCX":1,"RDX":2,"RSI":3,"RDI":4,"R8":5,"R9":6,"HEAP_BASE":0x100000,"MARK_BASE":0x200000,"decode_range":lambda *a:[],"edits_for":lambda *a:[],"load_image":lambda *a:None,"SHA256":"0"*64}),("re11_transient_storage115",{"BINARY":Path("/tmp"),"SHA256":"0"*64,"M64":(1<<64)-1,"M256":(1<<256)-1,"ToolError":_ToolError,"Boundary":_ToolError,"fail":lambda *a:(_ for _ in ()).throw(_ToolError(*a)),"decode":lambda *a:None}),("capstone.x86",{"X86_OP_IMM":1,"X86_OP_MEM":2,"X86_REG_RIP":3})]:
 _m=_Stub(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
sys.modules["capstone"].x86=sys.modules["capstone.x86"]
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

import sys,types
for _n in ['capstone.x86_const','foundation_millis']:
 _m=types.ModuleType(_n); _m.__getattr__=lambda k:0; sys.modules[_n]=_m
sys.modules['capstone.x86_const'].X86_OP_IMM=1;sys.modules['capstone.x86_const'].X86_OP_MEM=2;sys.modules['capstone.x86_const'].X86_REG_RIP=3

import types as _t
_mm=_t.ModuleType("mid_market_order_builder_115")
for _k,_v in {"RDI":0,"RSI":1,"RDX":2,"RCX":3,"R8":4,"R9":5,"HEAP_BASE":0x100000,"MASK":{8:(1<<64)-1},"BINARY":Path("/tmp"),"SHA256":"0"*64,"EvidenceError":_ToolError,"Halt":_ToolError,"Machine":_Dummy,"Panicked":_ToolError,"decode_range":lambda *a:[],"direct_sites":lambda *a:[],"load_image":lambda *a:None,"operand_text":lambda *a:""}.items(): setattr(_mm,_k,_v)
sys.modules["mid_market_order_builder_115"]=_mm
m=load('hashlinklist_insert_115')
class T(unittest.TestCase):
 def _rep(self):
  return m.HashLinkListRep(1,convert_threshold=3,
                           terminal=m.identity_transform)
 def test_bug(self):
  rep=self._rep()
  rec=m.Record(b"a")
  self.assertEqual(rep.insert(rec),("empty-bucket",0))
  with self.assertRaises(ValueError):
   rep.insert(rec)
  self.assertIsNone(rec.next)
  rep2=self._rep()
  recs=[m.Record(k) for k in (b"a",b"b",b"c",b"d")]
  for r in recs:
   rep2.insert(r)
  self.assertIsInstance(rep2.buckets[0],m.IndexNode)
  with self.assertRaises(ValueError):
   rep2.insert(recs[1])
  self.assertEqual([r.key for r in rep2.buckets[0].index],
                   [b"a",b"b",b"c",b"d"])
 def test_ok(self):
  rep=self._rep()
  for k in (b"a",b"c",b"b"):
   rep.insert(m.Record(k))
  head=rep.buckets[0]
  self.assertEqual(head.count,3)
  keys=[];node=head.next
  while node is not None:
   keys.append(node.key);node=node.next
  self.assertEqual(keys,[b"a",b"b",b"c"])
  self.assertEqual(rep.insert(m.Record(b"d")),("converted",0))
  self.assertEqual([r.key for r in rep.buckets[0].index],
                   [b"a",b"b",b"c",b"d"])
  self.assertEqual(rep.buckets[0].count,4)
  self.assertEqual(m.decode_varint32(m.encode_varint32(300)),(300,2))
  self.assertEqual(m.hex_encode(b"ab"),b"6162")
  self.assertEqual(m.compare_records(b"a",b"b"),-1)
  self.assertEqual(m.hash64(b""),m._EMPTY_HASH)
  with self.assertRaises(ValueError):
   m.hash64(b"x"*129)
