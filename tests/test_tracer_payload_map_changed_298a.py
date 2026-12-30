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
m=load('tracer_header_footer115')
class T(unittest.TestCase):
 def test_bug(self):
  mask=(1<<64)-1
  self.assertEqual(m.set_payload_map(-1,0),(mask,False))
  self.assertEqual(m.set_payload_map((1<<64)+1,0),(1,False))
  self.assertEqual(m.set_payload_map(-2,0),(mask,True))
  self.assertEqual(m.set_payload_map(1<<64,0),(1,True))
 def test_ok(self):
  self.assertEqual(m.set_payload_map(0,0),(1,True))
  self.assertEqual(m.set_payload_map(1,0),(1,False))
  self.assertEqual(m.set_payload_map(0,64),(1,True))
  self.assertEqual(m.set_payload_map(0,-1),(1<<63,True))
  with self.assertRaises(ValueError):
   m.set_payload_map(True,0)
  trace=m.Trace(timestamp=7,type_=3,payload_map=0,payload=b'ab')
  self.assertEqual(m.encode_trace(trace),
                   (7).to_bytes(8,'little')+b'\x03'
                   +(2).to_bytes(4,'little')+b'ab')
  self.assertEqual(len(m.header_payload()),90)
  writer=m.FakeWriter()
  tracer=m.Tracer(m.FakeClock(7),writer=writer)
  self.assertTrue(tracer.write_header().ok())
  self.assertEqual(len(writer.written[0]),103)
  self.assertTrue(tracer.write_footer().ok())
  self.assertEqual(len(writer.written[1]),13)
  self.assertEqual(tracer.build_footer_trace().payload_map,1)
  gated=m.Tracer(m.FakeClock(),sampling_period=2,skip_flags=0x02,
                 writer=m.FakeWriter())
  self.assertTrue(gated.should_skip_trace(m.K_TRACE_WRITE))
  self.assertEqual(gated.counter,0)
  self.assertTrue(gated.should_skip_trace(m.K_TRACE_GET))
  self.assertFalse(gated.should_skip_trace(m.K_TRACE_GET))
  full=m.Tracer(m.FakeClock(),max_trace_file_size=10,
                writer=m.FakeWriter(file_size=11))
  self.assertTrue(full.should_skip_trace(m.K_TRACE_GET))
