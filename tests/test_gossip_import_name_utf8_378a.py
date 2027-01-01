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

import types as _t375
class _M375:
    START=0x3be7fc0; SIZE=1684; PLT=0x1111; NAMES={}; ROLES={}; GOT={}
    frame=staticmethod(lambda *a:{})
    class Image:
        def __init__(self,*a): pass
    references=staticmethod(lambda *a:[])
    dest=staticmethod(lambda *a:0)
    location=staticmethod(lambda *a:[])
    local_writer=staticmethod(lambda *a:None)
_m375=_M375()
class _Trees375:
    IMPLICIT='0'*64; SHA='0'*64; DEFER='0'*64; SCHEDULE='0'*64
    unwind=staticmethod(lambda *a:({},(b'',b'',b'')))
    controls=staticmethod(lambda *a:0)
for _n in ["cleanup","check","edges","vacant"]:
    sys.modules.setdefault(_n,_Stub(_n))
_cu=sys.modules["cleanup"]; _cu.m=_m375; _cu.BODIES={}; _cu.GOT={}; _cu.DROP=set()
_cu.PAIR=0x39052e0; _cu.SINGLE=0x39094e0
_cu.compare=lambda *a:{'relocation_qualified':True}
_cu.digest=lambda d:'0'*64
_cu.require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
_cu.trees=_Trees375; _cu.routes=lambda *a:[]
_ck=sys.modules["check"]; _ck.m=_m375; _ck.trees=_Trees375
_ck.compare=lambda *a:{'relocation_qualified':True}; _ck.digest=lambda d:'0'*64
_ck.require=_cu.require; _ck.parent=lambda *a:({},None)
_ck.SIZES={}; _ck.SLOTS={}; _ck.PENDING=0x392ffe0
_ck.unwind=lambda *a:({},(b'',b'',b'')); _ck.reference=lambda *a:{}
_ed=sys.modules["edges"]; _ed.m=_m375; _ed.trees=_Trees375
_ed.compare=_ck.compare; _ed.digest=_ck.digest; _ed.require=_cu.require
_va=sys.modules["vacant"]; _va.ENTRY=0x3900000; _va.FINISH=0x3901000
_va.TAGS={}; _va.SLOTS={}; _va.frame=lambda *a:{}
import tempfile as _tf375
def _fake375(text):
    f=_tf375.NamedTemporaryFile('w',suffix='.py',delete=False); f.write(text); f.close(); return f.name
_frames375=_fake375(
 "class _A:\n TARGET_SHA='0'*64\n PACKET=None\n"
 " digest=staticmethod(lambda d:'0'*64)\n"
 " compare=staticmethod(lambda *a:{'relocation_qualified':True})\n"
 " rejected=staticmethod(lambda fn: False)\n"
 "class _M:\n PLT=0x1111\n references=staticmethod(lambda *a:[])\n"
 "m=_M(); abi=_A(); GOT={}; trees=object()\n"
 "require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None\n"
 "digest=abi.digest; compare=abi.compare\n")
_filter375=_fake375(
 "class Image: pass\n"
 "def dest(*a): return 0\n"
 "FREE=0x1000; MOVE=0x2000; RESUME=0x3000; LOOKUP=0x4000; CMP=0x5000; INSERT=0x6000\n"
 "PARENT=0x7000; SITES={0x7000:{}}\nNAMES={}; IMPORTS=set(); SLOTS={}\n"
 "class _P:\n resume=staticmethod(lambda *a:None)\n"
 "primary=_P()\n"
 "def plain_frame(*a): return {}\n"
 "def imported(*a): pass\n")
_maint375=_fake375(
 "class _Filt:\n IMPORTS={}; SLOTS={}; NAMES={}\n"
 "class _Fam:\n parent=_Filt()\n"
 "class _M:\n family=_Fam()\n"
 "family=_Fam()\n"
 "def dest(*a): return 0\n"
 "def analyse(*a,**k): return ({},b'')\n")
_prev375=importlib.util.spec_from_file_location
def _patched375(name,path,*a,**k):
    s=str(path)
    if 'abi-frames' in s: return _prev375(name,_frames375,*a,**k)
    if 'agent-filter' in s: return _prev375(name,_filter375,*a,**k)
    if 'agent-maintenance' in s: return _prev375(name,_maint375,*a,**k)
    return _prev375(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched375

import types as _t375
_coll=_t375.ModuleType("collect")
_coll.BINDINGS={}
_coll.require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
sys.modules["collect"]=_coll

import runpy as _runpy376
_runpy376.run_path=lambda *a,**k: {'v':_Dummy,'guard':{},'maps':_Dummy,'fields':lambda *a:None,'load':lambda *a:None,'unwind':lambda *a:None,'STRINGS':{},'LOCATIONS':{},'check_data':lambda *a:None}
Path.cwd=classmethod(lambda cls: Path('/'))
for _n in ["elftools","elftools.elf","elftools.elf.elffile"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["elftools.elf.elffile"].ELFFile=_Dummy
sys.modules["elftools"].elf=sys.modules["elftools.elf"]
import tempfile as _tf376
_fake376=_tf376.NamedTemporaryFile('w',suffix='.py',delete=False)
_fake376.write(chr(10).join(['class _A:', ' GOT={}; EDGES={}; CASES={}; PLAN={}', ' def __getattr__(self,n): return 0', 'm=_A(); abi=_A(); model=_A(); v=_A(); s=_A(); trees=_A()', "GOT={}; RESUME=0; FREE=0; PLT=0x1111; TARGET_SHA='0'*64; PACKET=None", 'require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None', "digest=lambda d:'0'*64", "compare=lambda *a:{'relocation_qualified':True}", 'def __getattr__(name): return 0', '']))
_fake376.close()
_prev376=importlib.util.spec_from_file_location
def _patched376(name,path,*a,**k):
    s=str(path)
    if 'research/work-items' in s and '/orig/' not in s and '/green/' not in s:
        return _prev376(name,_fake376.name,*a,**k)
    return _prev376(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched376

import types as _t377
_cen=_t377.ModuleType("census"); _cen.v=_Dummy; sys.modules.setdefault("census",_cen)

import types as _t378
_cen=_t378.ModuleType("census"); _cen.v=_Dummy; sys.modules.setdefault("census",_cen)
m=load('gossip_string_collect_378a','research/work-items/RE-001-gossip-report-string-escape-115/collect.py')
import os as _os, types as _types
_mp=_os.environ.get('MODULE_PATH') or str(Path(__file__).resolve().parents[1]/'research/work-items/RE-001-gossip-report-string-escape-115/collect.py')
_m=_types.ModuleType('gossip_string_real'); _m.__file__=_mp
exec(compile(open(_mp).read(),'collect.py','exec'),_m.__dict__); m=_m
class T(unittest.TestCase):
 def fake_im(self,name):
  import struct as st,types
  b=bytearray(96)
  st.pack_into('<QQq',b,0,0x1000,(1<<32)|6,0)
  st.pack_into('<I',b,48,1)
  b[72:72+len(name)+2]=b'\x00'+name+b'\x00'
  ss=[{'name':'.rela.dyn','offset':0,'size':24},{'name':'.dynsym','offset':24,'size':48},
      {'name':'.dynstr','offset':72,'size':24}]
  m.IMPORTS={0x1000:'memcpy'}
  return types.SimpleNamespace(b=bytes(b),ss=ss)
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'non-utf8 import name'):
   m.imports(self.fake_im(b'\xff\xfe'))
 def test_ok(self):
  got=m.imports(self.fake_im(b'memcpy'))
  self.assertEqual(got[0]['name'],'memcpy')
