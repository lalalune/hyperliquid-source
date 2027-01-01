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
 if 'padadapter' in str(path): return _orig_spec(name,_stub.name,*a,**k)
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
    if False and str(path).endswith("census.py"): return _prev_spec(name,_stub.name,*a,**k)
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

import types as _t4
for _n in ["verify","rebuild","replay_replace","replay_queue","placement","x86_115"]:
    sys.modules.setdefault(_n,_Stub(_n))
_x=sys.modules["x86_115"]; _x.HEAP_BASE=0x100000; _x.Machine=_Dummy
for _i,_r in enumerate(["RAX","RCX","RDI","RDX","RSI","RSP","R8"]): setattr(_x,_r,_i)
sys.modules["byte_progress"].require=lambda ok,msg=None: None

import types as _t5
_own=_t5.ModuleType("ownership"); _own.ROOT=Path("/tmp"); sys.modules["ownership"]=_own

import json as _json366
for _n in ["inventory","rebuild","states"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["ownership"].Image=_Dummy
sys.modules["ownership"].TARGET=Path("/tmp")
sys.modules["ownership"].SHA="0"*64
sys.modules["ownership"].load_fdes=lambda *a:[]
_st=sys.modules["states"]
_st.HERE=Path("/tmp"); _st.LEFT=0; _st.RIGHT=1; _st.own=_Stub("own")
_st.save=lambda *a:None; _st.sha=lambda *a:"0"*64
_st.check=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
_st.json=_json366

for _n in ["measure","functions","verify","capstone"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["inventory"].ITEMS=Path("/tmp")
sys.modules["functions"].SHA="0"*64
_prev_spec3=importlib.util.spec_from_file_location
def _patched_spec3(name,path,*a,**k):
    if False and str(path).endswith("replay.py"): return _prev_spec3(name,_stub.name,*a,**k)
    return _prev_spec3(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec3

for _n in ["census","gen_records","tools","analyze","collect"]:
    sys.modules.setdefault(_n,_Stub(_n))
_prev_spec4=importlib.util.spec_from_file_location
def _patched_spec4(name,path,*a,**k):
    try:
        if path and not Path(path).exists(): return _prev_spec4(name,_stub.name,*a,**k)
    except Exception: pass
    return _prev_spec4(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec4

import types as _t371
_tg=_t371.ModuleType("target"); _tg.HERE=Path("/tmp"); _tg.Target=_Dummy
_tg.base=_t371.SimpleNamespace(match=lambda *a:None,require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None,SHA="0"*64)
sys.modules.setdefault("target",_tg)

import runpy as _runpy373
_runpy373.run_path=lambda p: {'cal':{},'read':lambda *a:b'','symbol':lambda *a:'','functions':lambda d:({},{}),'sup':{'reg':{'Build':_Dummy}}}
sys.modules['capstone'].Cs=lambda *a: _t371.SimpleNamespace(detail=False)
open(_stub.name,'w').write("from pathlib import Path\nVECTORS=Path('/tmp')\nimport types as _t\nnested=_t.SimpleNamespace(MATCHES={},rel=lambda *a:0)\nrefs=lambda *a:[]\nsha=lambda b:''\n")

import hashlib as _hl373
for _n in ["node115_sub256_inplace_borrow","vaults_registry_i3925","abci_greeting_115"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["node115_sub256_inplace_borrow"].demand=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
sys.modules["node115_sub256_inplace_borrow"].readme_counts=lambda r:""
sys.modules["vaults_registry_i3925"].load=lambda:{"windows":[]}
sys.modules["vaults_registry_i3925"].upsert_windows=lambda *a,**k:None
_runpy373.run_path=lambda p: {'cal':{},'read':lambda *a:b'','symbol':lambda *a:'','functions':lambda d:({},{}),'sup':{'reg':{'Build':_Dummy}},'sha':lambda b:_hl373.sha256(b).hexdigest(),'fields':lambda *a:[],'release':{'lock':{'liner':{}}}}
_orig_rel373=Path.relative_to
def _rel373(self,*a,**k):
    try: return _orig_rel373(self,*a,**k)
    except ValueError: return Path('research/work-items/RE-001-node115-residual-outcome-actions')
Path.relative_to=_rel373
_orig_isfile373=Path.is_file
Path.is_file=lambda self: True if str(self).endswith('tools/byte_progress.py') else _orig_isfile373(self)

open(_stub.name,'a').write("import types as _tl\nLEAD=_tl.SimpleNamespace(disasm=lambda *a,**k:['call x'])\nTAB=chr(9)\n")
open(_stub.name,'a').write("class Target: pass\nimport types as _tt\nbase=_tt.SimpleNamespace(match=lambda *a:None,require=lambda ok,msg=None:None,SHA='0'*64)\n")

open(_stub.name,'a').write("model=lambda *a:None\nrequire=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None\ndigest=lambda b:''\nFREE=(4,'free',0)\nRESUME=(4,'resume',0)\n")

import types as _t377, hashlib as _hl377
for _n in ["elftools.dwarf","elftools.dwarf.callframe"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["elftools.dwarf"].callframe=sys.modules["elftools.dwarf.callframe"]
def _req377(ok,msg=None):
    if not ok: raise ValueError(msg)
_runpy373.run_path=lambda p: {'cal':{},'read':lambda *a:b'','symbol':lambda *a:'','functions':lambda d:({},{}),'sup':{'reg':{'Build':_Dummy}},'sha':lambda b:_hl377.sha256(b).hexdigest(),'fields':lambda *a:[],'release':{'lock':{'liner':{}}},'uc':_t377.SimpleNamespace(SHA256='0'*64),'require':_req377,'v':_t377.SimpleNamespace(state=_t377.SimpleNamespace(Target=_Dummy),sha=lambda b:_hl377.sha256(b).hexdigest(),SHA='0'*64),'guard':{},'load':lambda *a:([],{}),'obj_functions':lambda *a:{}}
_prev_read_text377=Path.read_text
def _read_text377(self,*a,**k):
    try:
        r=_prev_read_text377(self,*a,**k)
        return '{}' if r=='' and self.suffix=='.json' else r
    except FileNotFoundError:
        return '{}' if self.suffix=='.json' else ''
Path.read_text=_read_text377

import types as _t380
for _n in ["elf_index","fde_extents"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["elf_index"].sections=lambda b:[]
sys.modules["fde_extents"].eh_frame_records=lambda *a:([],[])
_prev_rp=_runpy373.run_path
def _rp380(p):
    d=_prev_rp(p); d.update(v=_t380.SimpleNamespace(),guard={},load=lambda *a:None,fields=lambda *a:[]); return d
_runpy373.run_path=_rp380

import types as _t389
_cl=_t389.ModuleType("cleanup"); _cl.SINGLE=0; _cl.digest=lambda b:""
_cl.m=_t389.SimpleNamespace(MD=_t389.SimpleNamespace(disasm=lambda *a:[]),Image=_Dummy,SIZE=0,analyse=lambda *a:None)
_cl.parent=lambda *a,**k:None
_cl.require=lambda ok,msg=None: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
_cl.trees=_t389.SimpleNamespace(HERE=Path("/tmp"))
sys.modules.setdefault("cleanup",_cl)
open(_stub.name,'a').write("class Image: pass\ndest=lambda *a:0\nresume=lambda *a:0\n")

import types as _t389b
def _req389(ok,msg=None):
    if not ok: raise ValueError(msg)
# capstone.x86 constants
_cx=_t389b.ModuleType("capstone.x86")
for _i,_n in enumerate(["X86_OP_IMM","X86_OP_MEM","X86_REG_FS","X86_REG_RIP"]): setattr(_cx,_n,_i+1)
sys.modules["capstone.x86"]=_cx; sys.modules["capstone"].x86=_cx
sys.modules["capstone"].CS_ARCH_X86=1; sys.modules["capstone"].CS_MODE_64=2; sys.modules["capstone"].__version__="0"
# stub-file attributes used at import time by abi-frames / maintenance family
open(_stub.name,'a').write("compare=lambda *a:None\nFUNCTIONS={}\nTEXT={}\nPATHS={}\nSLOTS={}\nclass _P:\n HELPERS={}\nparent=_P()\nparent.primary=_P()\n")
# check / edges / rehash / byte_progress / collect stubs
_ck=_t389b.ModuleType("check"); _ck.require=_req389; _ck.compare=lambda *a:None; _ck.digest=lambda b:""
_ck.c=_t389b.SimpleNamespace(DROP=set()); _ck.trees=_t389b.SimpleNamespace(BODIES={},IMPORTS={},MESSAGES={},ALLOCATIONS=set(),unwind=lambda *a:None)
_ck.m=_t389b.SimpleNamespace(NAMES={},TABLES={},MD=_t389b.SimpleNamespace(disasm=lambda *a:[]),dest=lambda *a:0,location=lambda *a:None,family=_t389b.SimpleNamespace(PATHS={},SLOTS={},MESSAGE=b"",primary=_t389b.SimpleNamespace(LITERALS={})))
_ck.vacant=_t389b.SimpleNamespace(FINISH=0); _ck.PENDING=0; _ck.SLOTS={}
for _n in ["c","edge","fde_extents","helper","imports","objects","relocs","resolve","select","sha","unwind"]: setattr(_ck,_n,getattr(_ck,_n,lambda *a,**k:None))
sys.modules["check"]=_ck
_ed=_t389b.ModuleType("edges"); _ed.HERE=Path("/tmp"); _ed.JEMALLOC="x/linked.bin"; _ed.LEAVES=set()
_ed.check_tls=lambda *a:None; _ed.digest=lambda b:""; _ed.require=_req389; _ed.m=_ck.m; _ed.trees=_ck.trees
sys.modules.setdefault("edges",_ed)
_rh=_t389b.ModuleType("rehash"); _rh.CLEANUP={}; _rh.SLOTS={}; _rh.TAGS={}; _rh.IMPORTS={}; _rh.TEXT={}; _rh.unwind=lambda *a:None
sys.modules.setdefault("rehash",_rh)
_bp=_t389b.ModuleType("byte_progress"); _bp.compare=lambda *a:None; _bp.digest=lambda b:""; _bp.require=_req389
sys.modules["byte_progress"]=_bp
_co=_t389b.ModuleType("collect"); _co.require=_req389; _co.BINDINGS={}; _co.TARGET=Path("/tmp"); _co.PACKET=Path("/tmp"); _co.SHA="0"*64
_co.Image=_Dummy; _co.collect=lambda *a:None; _co.obligations=lambda *a:None; _co.imports=lambda *a:None; _co.dump=lambda v:""
sys.modules["collect"]=_co
_ck.m.primary=_t389b.SimpleNamespace(LITERALS={})
_prev_rp389=_runpy373.run_path
def _rp389(p):
    d=_prev_rp389(p); d.update(helper_frame=lambda *a,**k:None); return d
_runpy373.run_path=_rp389

import subprocess as _sp390, types as _t390
_orig_run390=_sp390.run
def _run390(cmd,*a,**k):
    if cmd and cmd[0] in ('readelf','objdump'): return _t390.SimpleNamespace(stdout='',returncode=0)
    return _orig_run390(cmd,*a,**k)
_sp390.run=_run390
_prev_rb390=Path.read_bytes
def _rb390(self):
    if self.name in ('hl-node-115.bin','hl-node'): return b''
    return _prev_rb390(self)
Path.read_bytes=_rb390

import types as _t391
for _n in ["bole_rate115","unwind_compare_115"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["bole_rate115"].SHA256="0"*64
sys.modules["bole_rate115"].load_image=lambda *a:None
sys.modules["unwind_compare_115"].Image=_Dummy
sys.modules["unwind_compare_115"].SHA256="0"*64
sys.modules["unwind_compare_115"].load_target=lambda *a:None
sys.modules["byte_progress"].compare_data=lambda *a:None
sys.modules["byte_progress"].loads_evidence=lambda *a:None
sys.modules["fde_extents"].fde_extents=lambda *a:([],[])
_pf391=Path.is_file
Path.is_file=lambda self: True if str(self).endswith('tools/bole_rate115.py') else _pf391(self)
open(_stub.name,'a').write("import types as _ts\nbp=_ts.SimpleNamespace(digest=lambda b:'')\n")

import types as _t392
_rj=_t392.ModuleType("replay_join")
_rj.c=_t392.SimpleNamespace(Obj=None,SHA="0"*64,Target=_Dummy,rows_for=lambda *a:[],demangle=lambda x:x,byte_progress=_t392.SimpleNamespace(compare=lambda *a:{'relocation_qualified':True,'raw_equal_bytes':0}))
_rj.digest=lambda b:""; _rj.eh_frame_records=lambda *a:([],[]); _rj.resolve=lambda *a:0; _rj.symbol=lambda *a:""; _rj.unwind=lambda *a:[]
sys.modules.setdefault("replay_join",_rj)
_ck392=sys.modules.get("check")
if _ck392 is not None:
    _ck392.TASK_GOT={}; _ck392.rebuild=lambda *a:None; _ck392.eh_frame_records=lambda *a:([],[])
    _ck392.resolve=lambda *a:0; _ck392.symbol=lambda *a:""; _ck392.unwind=lambda *a:[]; _ck392.digest=lambda b:""
    _ck392.c.demangle=lambda x:x; _ck392.c.rows_for=lambda *a:[]
    _ck392.c.byte_progress=_t392.SimpleNamespace(compare=lambda *a:{})

import types as _t395
sys.modules.setdefault("compare",_Stub("compare"))
_pf395=Path.is_file
Path.is_file=lambda self: True if str(self).endswith(('tools/byte_progress.py','tools/elf_index.py','artifacts/node/115/hl-node')) else _pf395(self)

import types as _t396
def _req396(ok,msg=None):
    if not ok: raise ValueError(msg)
_prev_rp396=_runpy373.run_path
def _rp396(p):
    d=_prev_rp396(p)
    d.update(unwind=_Stub("unwind"),C={},F={},T={},R={},E={},
             uc=_t396.SimpleNamespace(SHA256="0"*64,load_target=lambda *a:None),
             require=_req396,encoded=lambda v:b"",x=_Stub("x"),
             records=lambda *a:{},compare=_t396.SimpleNamespace(digest=lambda *a:""))
    return d
_runpy373.run_path=_rp396
for _n in ["objects"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["x86_115"].EvidenceError=ValueError
sys.modules["x86_115"].STACK_TOP=0x300000
sys.modules["x86_115"].POISON=0
for _i,_r in enumerate(["R10","R11","R12","R13","R14","R15","RBX","RBP"]):
    setattr(sys.modules["x86_115"],_r,20+_i)

sys.modules["byte_progress"].load_registry=lambda *a,**k:None

import types as _t398
_aw=_t398.ModuleType("action_wire_signing_digest_115"); _aw.Image=_Dummy; sys.modules.setdefault("action_wire_signing_digest_115",_aw)

import runpy as _rp398, types as _t398b
def _req398(ok,msg=None):
    if not ok: raise ValueError(msg)
_rp398.run_path=lambda p: {'V':{'R':{}},'uc':_t398b.SimpleNamespace(SHA256='0'*64),'require':_req398,'encoded':lambda v:b'','short':lambda s:s,'compare':lambda *a:('match',[]),'helper':lambda *a:{},'Definitions':_Dummy}

import types as _t399, hashlib as _hl399
def _req399(ok,msg=None):
    if not ok: raise ValueError(msg)
_bp399=_t399.ModuleType("byte_progress")
_bp399.compare=lambda *a,**k:None; _bp399.digest=lambda b:_hl399.sha256(b).hexdigest()
_bp399.require=_req399; _bp399.load_registry=lambda *a,**k:None
_bp399.compare_data=lambda *a:None; _bp399.loads_evidence=lambda *a:None
sys.modules["byte_progress"]=_bp399
_ei399=_t399.ModuleType("elf_index"); _ei399.sections=lambda b:[]
sys.modules["elf_index"]=_ei399
_fe399=_t399.ModuleType("fde_extents")
_fe399.eh_frame_records=lambda *a:([],[]); _fe399.fde_extents=lambda *a:([],[])
sys.modules["fde_extents"]=_fe399
_ob399=_t399.ModuleType("objects")
_ob399.HERE=Path("/tmp"); _ob399.ROOT=Path("/tmp"); _ob399.Image=_Dummy
_ob399.functions_in=lambda *a:{}
sys.modules["objects"]=_ob399
_fn399=_t399.ModuleType("functions")
for _n in ["ARGS","CALLS","DEPENDENCIES","FUNCTIONS","MARKS","SLOTS"]: setattr(_fn399,_n,{})
_fn399.SHA="0"*64
sys.modules["functions"]=_fn399
_pf399=_t399.ModuleType("packet_files"); _pf399.as_registered=lambda *a,**k:None
sys.modules["packet_files"]=_pf399
_uc399=_t399.ModuleType("unwind_compare_115")
_uc399.Image=_Dummy; _uc399.SHA256="0"*64; _uc399.load_target=lambda *a:None
sys.modules["unwind_compare_115"]=_uc399
_cs399=sys.modules.get("capstone") or _Stub("capstone")
_cs399.Cs=lambda *a,**k:_t399.SimpleNamespace(detail=False,disasm=lambda *a,**k:[])
_cs399.CS_ARCH_X86=1; _cs399.CS_MODE_64=2
sys.modules["capstone"]=_cs399
import runpy as _rp399
_rp399.run_path=lambda p:{'lib':_Stub("lib"),'sha':lambda b:_hl399.sha256(b).hexdigest(),
 'table':lambda *a:[],'cal':{},'read':lambda *a:b'','symbol':lambda *a:'',
 'functions':lambda d:({},{}),'require':_req399,'fields':lambda *a:[],
 'sup':{'reg':{'Build':_Dummy}},'release':{'lock':{'liner':{}}}}

import os as _os400
_os400.environ["HL_REPO_ROOT"]="/tmp"
_orig_is_file=Path.is_file
Path.is_file=lambda self: True if self.name in ("byte_progress.py","elf_index.py") else _orig_is_file(self)
_orig_read_text400=Path.read_text
def _rt400(self,*a,**k):
    try: return _orig_read_text400(self,*a,**k)
    except FileNotFoundError: return "{}" if self.name=="operands.json" else ""
Path.read_text=_rt400
for _n in ["CALLS","FMT","LABEL","SLOTS","STARTS","TARGETS","DEPENDENCIES","FUNCTIONS"]:
    if not hasattr(sys.modules["functions"],_n): setattr(sys.modules["functions"],_n,{} if _n!="LABEL" else "x")
import types as _t400
_et=_t400.ModuleType("elftools"); _ete=_t400.ModuleType("elftools.elf"); _etf=_t400.ModuleType("elftools.elf.elffile")
_etf.ELFFile=_Dummy; _ete.elffile=_etf; _et.elf=_ete
sys.modules["elftools"]=_et; sys.modules["elftools.elf"]=_ete; sys.modules["elftools.elf.elffile"]=_etf
for _n in ["census","compare"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["census"].object_functions=lambda *a:[]
sys.modules["compare"].object_operands=lambda *a:[]; sys.modules["compare"].payload=lambda *a:b""
_V400={"uc":_t400.SimpleNamespace(SHA256="0"*64,Object=_Dummy),"R":{},"sha":lambda b:_hl399.sha256(b).hexdigest(),
 "require":_req399,"normalize":lambda d:None,"source":lambda:[],"frame":lambda a:{},"lib":_t400.SimpleNamespace(short=lambda s:s)}
_rp399.run_path=lambda p:{"V":_V400,"helper":lambda *a:None,"lib":_Stub("lib"),"sha":lambda b:_hl399.sha256(b).hexdigest(),
 "table":lambda *a:[],"cal":{},"read":lambda *a:b"","symbol":lambda *a:"","functions":lambda d:({},{}) ,
 "require":_req399,"fields":lambda *a:[],"sup":{"reg":{"Build":_Dummy}},"release":{"lock":{"liner":{}}}}
m=load('bridge_abi_parse_obj_truncated_section_400a','research/work-items/RE-001-i3917-bridge-abi-and-state-serialize/verify.py')
import struct, tempfile
from pathlib import Path
def _elf(text_off,text_size):
 buf=bytearray(320)
 struct.pack_into('<Q',buf,40,64)
 struct.pack_into('<HHH',buf,58,64,3,2)
 strs=b'\x00.text.foo\x00.shstrtab\x00'
 buf[256:256+len(strs)]=strs
 struct.pack_into('<IIQQQQIIQQ',buf,128,1,1,0,0,text_off,text_size,0,0,1,0)
 struct.pack_into('<IIQQQQIIQQ',buf,192,11,3,0,0,256,len(strs),0,0,1,0)
 f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(buf)); f.close()
 return Path(f.name)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'truncated section'):
   m.parse_obj(_elf(10000,10))
 def test_ok(self):
  out=m.parse_obj(_elf(316,4))
  self.assertEqual(out[0][0],'.text.foo'); self.assertEqual(len(out[0][1]),4)
