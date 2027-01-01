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

import types as _t2
for _n in ["gate_callee_static","foundation_millis","build_provenance","fee_schedule_gate_static","fee_schedule_sources_static","nonce_ordering_static","numpy"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["foundation_millis"].decode_export=lambda *a:None
sys.modules["build_provenance"].program_headers=lambda *a:[]
for _n in ["abci_compact_root115","registry_create_115","byte_windows_io","byte_progress","nonce_ordering_static"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["byte_windows_io"]._load_registry_file=lambda *a:None
sys.modules["byte_windows_io"]._shard_paths=lambda *a:[]
sys.modules["byte_windows_io"]._unique_object=lambda p:dict(p)
sys.modules["fee_schedule_gate_static"].ROOT=Path("/tmp")
sys.modules["fee_schedule_gate_static"].require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
sys.modules["fee_schedule_gate_static"].code=lambda *a:b""
sys.modules["fee_schedule_gate_static"].SHA="0"*64
sys.modules["fee_schedule_gate_static"].SIZE=0
sys.modules["fee_schedule_gate_static"].CALLER=0
sys.modules["foundation_millis"].require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None

import tempfile as _tf
_stub=_tf.NamedTemporaryFile('w',suffix='.py',delete=False);_stub.write("from pathlib import Path\nVECTORS=Path('/tmp')\n");_stub.close()
_orig_spec=importlib.util.spec_from_file_location
def _patched_spec(name,path,*a,**k):
 if 'collect.py' in str(path) or 'padadapter' in str(path): return _orig_spec(name,_stub.name,*a,**k)
 return _orig_spec(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec

for _n in ["relobj","relnode","export_excerpts","entry_start_static"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["export_excerpts"].WINDOWS=[]
_orig_read_text=Path.read_text
def _patched_read_text(self,*a,**k):
    try: return _orig_read_text(self,*a,**k)
    except FileNotFoundError:
        return '{"crate":"x"}' if self.name=="plan.json" else ""
Path.read_text=_patched_read_text
_prev_spec=importlib.util.spec_from_file_location
def _patched_spec2(name,path,*a,**k):
    return _prev_spec(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec2
def load(name,src=None):
    override=os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
    root=Path(__file__).resolve().parents[1]
    if src and (root/src).exists():
        spec=importlib.util.spec_from_file_location(name,root/src);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
    sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

import types as _t3
for _n in ["lib","check","scan","inventory","decode","owners","elftools","elftools.elf","elftools.elf.elffile"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["lib"].ROOT=Path("/tmp")
sys.modules["check"].decode=lambda *a:[]
sys.modules["check"].images=lambda *a:[]
sys.modules["check"].md=None
sys.modules["elftools.elf.elffile"].ELFFile=_Dummy
sys.modules["elftools"].elf=sys.modules["elftools.elf"]
sys.modules["elftools.elf"].elffile=sys.modules["elftools.elf.elffile"]

import subprocess as _sp
class _R:
 stdout=''
_sp.run=lambda *a,**k:_R()
sys.modules['subprocess']=_sp
_orig_rb=Path.read_bytes
def _patched_rb(self,*a,**k):
 try: return _orig_rb(self,*a,**k)
 except FileNotFoundError: return b''
Path.read_bytes=_patched_rb
Path.relative_to=lambda self,*a,**k:self
for _n in ["unicorn","unicorn.x86_const","error_wrap_dispatch_50df400_115","replay_marker","byte_progress"]:
 sys.modules.setdefault(_n,_Stub(_n))
sys.modules["error_wrap_dispatch_50df400_115"].DESCRIPTOR_FN=0
sys.modules["error_wrap_dispatch_50df400_115"].error_wrap=lambda *a:0
sys.modules["byte_progress"].compare_data=lambda *a:{}
sys.modules["byte_progress"].load_coverage=lambda *a:None
for _n in ["ALT","DIRECT","DISCARD","FINISH","PEER"]:
 setattr(sys.modules["replay_marker"],_n,0)
sys.modules["replay_marker"].GOT={}
sys.modules["replay_marker"].c=_Stub("c")
sys.modules["replay_marker"].digest=lambda *a:""
sys.modules["replay_marker"].eh_frame_records=lambda *a:({},[])
sys.modules["replay_marker"].poll=lambda *a:None
sys.modules["replay_marker"].rebuild=_Stub("rebuild")
sys.modules["replay_marker"].resolve=lambda *a:0
sys.modules["replay_marker"].symbol=lambda *a:""
sys.modules["replay_marker"].unwind=lambda *a:None
import runpy as _rp
def _fake_run_path(path,*a,**k):
 return {"check":lambda ok,msg=None:(_ for _ in ()).throw(ValueError(msg)) if not ok else None,
  "sha":lambda d:"0"*64,"PACKET":Path("/tmp"),"START":0x1000,"SLICE":0x2000,"SHA":"0"*64}
_rp.run_path=_fake_run_path
sys.modules["runpy"]=_rp

_rd368=_Stub("replay_discard");_rd368.c=_Stub("rd_c");_rd368.digest=lambda d:"0"*64;_rd368.eh_frame_records=lambda *a:({},[]);_rd368.rebuild=_Stub("rd_rebuild");_rd368.resolve=lambda *a:0;_rd368.symbol=lambda *a:"";_rd368.unwind=lambda *a:b"";_rd368.ALT=[]
sys.modules.setdefault("replay_discard",_rd368)
sys.modules.setdefault("census",_Stub("census"))
sys.modules["census"].GOT={}
sys.modules["census"].v=_Stub("census_v")
sys.modules["check"].TASK_GOT={}
sys.modules["check"].EDGES={"read":[],"release":[]}
sys.modules["check"].READ="read";sys.modules["check"].RELEASE="release";sys.modules["check"].STAGE=0
for _n in ["context","sets","locus","levels"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["levels"].c=_Stub("levels_c")
sys.modules["levels"].SLOTS={}
_rp2=_Stub("replay")
_rp2.census=_Stub("replay_census"); _rp2.digest=lambda d:"0"*64
_rp2.eh_frame_records=lambda *a:({},[]); _rp2.rebuild=_Stub("rebuild"); _rp2.unwind=lambda *a:b""
sys.modules.setdefault("replay",_rp2)
_rj=_Stub("replay_join")
class _Discard: STAGE=0x2aad5d0; INNER={0x2aae3b0:[0x2aad5d0,0x64df4a0]}
class _Spawn: TASK_GOT={}; SLOTS=[(0,"poll"),(0,"schedule"),(0,"dealloc"),(0,"try_read_output"),(0,"drop_join_handle_slow"),(0,"drop_abort_handle"),(0,"shutdown")]
_rj.discard=_Discard; _rj.spawn=_Spawn; _rj.c=_Stub("rj_c")
_rj.digest=lambda d:"0"*64; _rj.eh_frame_records=lambda *a:({},[])
_rj.rebuild=_Stub("rj_rebuild"); _rj.resolve=lambda *a:0
_rj.symbol=lambda *a:""; _rj.unwind=lambda *a:b""
sys.modules.setdefault("replay_join",_rj)

for _n in ["elfview", "register_census_delta"]:
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elfview"].View = _Dummy
sys.modules["register_census_delta"].register = lambda *a: None
import tempfile as _tf2
_frames = _tf2.NamedTemporaryFile('w', suffix='.py', delete=False)
_frames.write("class _M:\n PLT=0\n references=staticmethod(lambda *a:[])\nm=_M()\ntrees=object()\nrequire=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None\ndigest=lambda d:'0'*64\ncompare=lambda *a:{'relocation_qualified':True}\n")
_frames.close()
_prev3 = importlib.util.spec_from_file_location
def _patched_spec3(name, path, *a, **k):
    if 'abi-frames' in str(path):
        return _prev3(name, _frames.name, *a, **k)
    return _prev3(name, path, *a, **k)
importlib.util.spec_from_file_location = _patched_spec3

import tempfile as _tf3
_visitor = _tf3.NamedTemporaryFile('w', suffix='.py', delete=False)
_visitor.write("class _Model:\n pass\nmodel=_Model()\nFREE=(4,'free',0x1000)\nRESUME=(4,'resume',0x2000)\nrequire=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None\ndigest=lambda d:'0'*64\n")
_visitor.close()
_prev4 = importlib.util.spec_from_file_location
def _patched_spec4(name, path, *a, **k):
    if 'map-evm-state' in str(path):
        return _prev4(name, _visitor.name, *a, **k)
    return _prev4(name, path, *a, **k)
importlib.util.spec_from_file_location = _patched_spec4

for _n in ["rehash","verify","arena_grow_115"]:
    sys.modules.setdefault(_n,_Stub(_n))
for _n in ["ArenaGrow","BadAlloc","BadArrayNewLength","Hooks","LengthError","NotifyTracker"]:
    setattr(sys.modules["arena_grow_115"],_n,type(_n,(Exception,),{}))
sys.modules["byte_progress"].compare=lambda *a:{}
sys.modules["byte_progress"].digest=lambda d:'0'*64
sys.modules["byte_progress"].require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
sys.modules["check"].HERE=Path('/tmp'); sys.modules["check"].Path=Path
sys.modules["check"].check=lambda *a:None; sys.modules["check"].digest=lambda d:'0'*64
sys.modules["check"].m=_Dummy; sys.modules["check"].trees=_Dummy
sys.modules["check"].require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
_orig_is_file=Path.is_file
Path.is_file=lambda self,*a,**k: True if self.name=='byte_progress.py' else _orig_is_file(self,*a,**k)

import types as _t373
for _n in ["cleanup","insertions","compare","verify","vacant"]:
    sys.modules.setdefault(_n,_Stub(_n))
class _M373: START=0x3be7fc0; SIZE=1684; PLT=0x1111
sys.modules["cleanup"].m=_M373
sys.modules["cleanup"].compare=lambda *a:{}
sys.modules["cleanup"].digest=lambda d:'0'*64
sys.modules["cleanup"].require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
sys.modules["cleanup"].routes=lambda *a:[]
sys.modules["cleanup"].trees=_Stub("trees373")
sys.modules["insertions"].insertions=lambda *a:None
sys.modules["compare"].c=_Stub("c373"); sys.modules["compare"].edge=lambda *a:None
sys.modules["compare"].fde_extents=_Stub("fe373"); sys.modules["compare"].imports=lambda *a:None
sys.modules["compare"].sha=lambda d:'0'*64; sys.modules["compare"].unwind=lambda *a:None
sys.modules["verify"].m=_M373
m=load('advance_census_373a','research/work-items/RE-001-advance-max-field-raise-115/census.py')
import contextlib, io, tempfile
from pathlib import Path as _P
class _Proc:
 stdout=[]
 returncode=0
 def wait(self): pass
class _Out:
 def __init__(self,text): self.stdout=text
class _Sub:
 PIPE=-1
 text=''
 @staticmethod
 def Popen(*a,**k): return _Proc()
 @classmethod
 def run(cls,*a,**k): return _Out(cls.text)
class T(unittest.TestCase):
 def _run(self,text):
  with tempfile.TemporaryDirectory() as tmp:
   binary=_P(tmp)/'bin'; binary.write_bytes(b'\0'*64)
   saved=(m.BINARY,m.subprocess)
   try:
    m.BINARY=binary; m.subprocess=_Sub; _Sub.text=text
    buf=io.StringIO()
    with contextlib.redirect_stdout(buf): m.main()
    return buf.getvalue()
   finally: m.BINARY,m.subprocess=saved
 def test_bug(self):
  text=('0000000005f6f4000 0000 R_X86_64_RELATIVE 0000000000001234\n'
        '0000000000001000 0000 R_X86_64_RELATIVE 0000000005f6f400\n')
  out=self._run(text)
  self.assertIn('advance 0x5f6f400: direct calls: []',out)
  self.assertEqual(out.count('RELATIVE addends: 1'),1,out)
  self.assertIn('RELATIVE addends: 0',out)
 def test_ok(self):
  out=self._run('0000000000001000 0000 R_X86_64_RELATIVE 0000000005f6f430\n')
  self.assertIn('RELATIVE addends: 1',out)
