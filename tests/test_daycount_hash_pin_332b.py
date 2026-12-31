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
m=load('daycount115_static')
class T(unittest.TestCase):
 def _analyze(self):
  import struct,sys,types
  locs=[(0x64053c0,'date/mod.rs',2325,9),(0x6405420,'internals.rs',80,9),(0x64053d8,'date/mod.rs',2326,27),(0x64053f0,'date/mod.rs',2326,9)]
  panics=[(0x64df848,0x1681e40),(0x64df620,0x1680cbf),(0x64df520,0x1681da0)]
  prefix='/home/ubuntu/hl/code_Mainnet/z_vendor/chrono/src/naive/'
  raw={}; paths={}; entries=[]
  for idx,(va,path,line,col) in enumerate(locs):
   blob=(prefix+path).encode(); pva=0x900000+idx*0x100
   raw[va]=struct.pack('<QQII',0,len(blob),line,col); paths[pva]=blob; entries.append((va,8,pva))
  for slot,addr in panics: entries.append((slot,8,addr))
  data=b''.join(struct.pack('<QQq',*e) for e in entries)
  class FakeImage:
   def __init__(self,blob): pass
   def read(self,va,size):
    if va in raw: return raw[va][:size]
    if va in paths: return paths[va][:size]
    return bytes(size)
   def section(self,name): return (None,0,len(data))
  class Ins:
   def __init__(self,address,size,operands):
    self.address=address; self.size=size; self.operands=operands
    self.mnemonic='mov'; self.bytes=bytes(size); self.op_str=''
   def reg_name(self,base): return base
  expected=[(0x1628fb5,0x46bcaa),(0x162905b,0x46be3b),(0x1629089,0x64053c0),(0x1629090,0x64df848),(0x1629096,0x6405420),(0x16290a2,0x64df620),(0x16290a8,0x64053d8),(0x16290b7,0x64df620),(0x16290bd,0x64053f0),(0x16290c4,0x64df520)]
  ins=[Ins(site,1,[types.SimpleNamespace(type=99,mem=types.SimpleNamespace(base='rip',disp=target-site-1))]) for site,target in expected]
  ins.append(Ins(m.START,(m.END-m.START)-len(ins),[]))
  cap=types.ModuleType('capstone'); cap.CS_ARCH_X86=1; cap.CS_MODE_64=2; cap.CS_OP_MEM=99
  class FakeCs:
   def __init__(self,*a): self.detail=False
   def disasm(self,body,start): return list(ins)
  cap.Cs=FakeCs
  frames=[{'start':m.START,'end':m.END,'fde':0x800000,'cie':0x800100}]+[{'start':a,'end':a+16} for _,a in panics]
  saved=(m.Image,m.eh_frame_records,sys.modules.get('capstone'))
  m.Image=FakeImage; m.eh_frame_records=lambda blob:(None,frames); sys.modules['capstone']=cap
  try: return m.analyze(data,strict=False)
  finally:
   m.Image,m.eh_frame_records,saved_cap=saved; sys.modules['capstone']=saved_cap
 def test_bug(self):
  saved=m.SHA256; m.SHA256='0'*64
  try:
   with self.assertRaises(ValueError): self._analyze()
  finally: m.SHA256=saved
 def test_ok(self):
  result=self._analyze()
  self.assertEqual(result['owner']['start'],hex(m.START))
  self.assertEqual(result['tables'][0]['va'],hex(m.TABLE1_VA))
  self.assertEqual(m.days_from_civil(1970,1,1),0)
  self.assertEqual(m.days_from_civil(2000,3,1)-m.days_from_civil(2000,2,29),1)
