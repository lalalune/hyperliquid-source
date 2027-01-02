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

import types as _t0
for _n in ["artifacts","elf_index","fde_extents","byte_progress"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["artifacts"].ROOT=Path("/tmp")
sys.modules["elf_index"].sections=lambda *a:[]
sys.modules["fde_extents"].fde_extents=lambda *a:(None,[],None)
sys.modules["fde_extents"].eh_frame_records=lambda *a:[]
sys.modules["fde_extents"].parse_cie=lambda *a:None
sys.modules["fde_extents"].sdata4=lambda *a:(0,0)
sys.modules["fde_extents"].sleb=lambda *a:(0,0)
sys.modules["fde_extents"].uleb=lambda *a:(0,0)
sys.modules["fde_extents"].INDIRECT_PCREL_SDATA4=0x9b
sys.modules["fde_extents"].PCREL_SDATA4=0x1b
sys.modules["byte_progress"].relaxation_bytes=lambda *a:b""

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
    if name=="census" and str(path).endswith("census.py"): return _prev_spec(name,_stub.name,*a,**k)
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
for _n in ["unicorn","unicorn.x86_const","refcount_increment_12a00_115","capstone"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["unicorn"].Uc=_Dummy
sys.modules["unicorn"].UC_ARCH_X86=1
sys.modules["unicorn"].UC_MODE_64=2
for _i,_r in enumerate(["UC_X86_REG_RAX","UC_X86_REG_RBX","UC_X86_REG_RCX","UC_X86_REG_RDX","UC_X86_REG_RSI","UC_X86_REG_RDI","UC_X86_REG_RBP","UC_X86_REG_RSP","UC_X86_REG_R8","UC_X86_REG_R9","UC_X86_REG_R10","UC_X86_REG_R11","UC_X86_REG_R12","UC_X86_REG_R13","UC_X86_REG_R14","UC_X86_REG_R15","UC_X86_REG_RIP"]):
    setattr(sys.modules["unicorn.x86_const"],_r,100+_i)
sys.modules["unicorn"].x86_const=sys.modules["unicorn.x86_const"]
sys.modules["refcount_increment_12a00_115"].refcount_increment=lambda c:(c+1)&0xffffffff
import tempfile as _tf2
_magic=_tf2.NamedTemporaryFile('w',suffix='.py',delete=False)
_magic.write(
"class _Magic:\n"
" def __getattr__(self,n): return _Magic()\n"
" def __call__(self,*a,**k): return _Magic()\n"
" def __getitem__(self,k): return _Magic()\n"
" def __setitem__(self,k,v): pass\n"
" def __add__(self,o): return _Magic()\n"
" __radd__=__add__\n"
" def __mul__(self,o): return _Magic()\n"
" __rmul__=__mul__\n"
" def __iter__(self): return iter(())\n"
" def __contains__(self,k): return False\n"
" def __bool__(self): return True\n"
" def __len__(self): return 0\n"
" def __str__(self): return 'stub'\n"
" __format__=lambda self,f='': 'stub'\n"
"def __getattr__(name): return _Magic()\n")
_magic.close()
_prev_spec3=importlib.util.spec_from_file_location
def _patched_spec3(name,path,*a,**k):
    if name in ('collector','collect','bulk','clone','visitor','nested','collectors','map_model','row_variants','helpers'): return _orig_spec(name,_magic.name,*a,**k)
    if str(path).endswith('collect.py'): return _orig_spec(name,path,*a,**k)
    return _prev_spec3(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec3

import runpy as _runpy, hashlib as _hl
def _chk(ok,msg='bad'):
 if not ok: raise ValueError(msg)
_lib={'sha':lambda d:_hl.sha256(d).hexdigest(),'check':_chk,'destination':lambda *a:0,'incoming':lambda *a:[],'twins':lambda *a:[],'unwind':lambda *a:None,'compare':lambda *a:{'relocation_qualified':True},'eh_frame_records':lambda *a:({},{}),'rejected':lambda *a:None,'HARNESS':Path('/tmp'),'CARGO':'cargo','compare_chain':None,'frame_at':lambda *a:b''}
_runpy.run_path=lambda *a,**k: dict(_lib)
for _n in ['unwind_compare_115','compare_chain','edges','compare','census_evidence','packet_files','visitor_reports','census']:
 sys.modules.setdefault(_n,_Stub(_n))
sys.modules['compare_chain'].sha=lambda d:_hl.sha256(d).hexdigest()
sys.modules['compare'].require=_chk
sys.modules['compare'].SHA='0'*64
sys.modules['edges'].require=_chk
sys.modules['edges'].digest=lambda d:_hl.sha256(d).hexdigest()
sys.modules['edges'].compare=lambda *a:{'relocation_qualified':True}
sys.modules['edges'].SLOTS={};sys.modules['edges'].trees={};sys.modules['edges'].m=None
_prev_spec4=importlib.util.spec_from_file_location
def _patched_spec4(name,path,*a,**k):
 if name in ('reader','pair_probe') or str(path).endswith('compare.py'): return _orig_spec(name,_magic.name,*a,**k)
 return _prev_spec4(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec4

for _n in ["vaults_registry_i3925","packet_files","visitor_reports","catalogue"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["vaults_registry_i3925"].load=lambda *a:None
sys.modules["vaults_registry_i3925"].upsert_windows=lambda *a:None
sys.modules["packet_files"].own_records=lambda *a:set()
sys.modules["visitor_reports"].VisitorReports=_Dummy

for _n in ["register_census_delta"]:
    sys.modules.setdefault(_n,_Stub(_n))
_prev_spec5=importlib.util.spec_from_file_location
def _patched_spec5(name,path,*a,**k):
    if name=="base": return _orig_spec(name,_magic.name,*a,**k)
    return _prev_spec5(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec5

_prev_spec6=importlib.util.spec_from_file_location
def _patched_spec6(name,path,*a,**k):
 if path is not None and not Path(path).exists(): return _orig_spec(name,_magic.name,*a,**k)
 return _prev_spec6(name,path,*a,**k)
importlib.util.spec_from_file_location=_patched_spec6
_orig_rel=Path.relative_to
def _patched_rel(self,*a,**k):
 try: return _orig_rel(self,*a,**k)
 except ValueError: return self
Path.relative_to=_patched_rel
_prev_read_text=Path.read_text
def _patched_read_text2(self,*a,**k):
 if self.name=='spec.json':
  try: return _prev_read_text(self,*a,**k)
  except FileNotFoundError: return '{"target":{"sha256":"x","path":"y","size":0},"ranges":{},"anchors":{},"literals":{},"relocations":{},"research_base":"x"}'
 return _prev_read_text(self,*a,**k)
Path.read_text=_patched_read_text2
for _n in ["ownership","packet","catalogue"]:
 sys.modules.setdefault(_n,_Stub(_n))
sys.modules["ownership"].Image=_Dummy
sys.modules["ownership"].TARGET=Path("/tmp")
sys.modules["ownership"].SHA="0"*64
sys.modules["ownership"].load_fdes=lambda *a:[]

import types as _t6
for _n in ["elftools.elf.relocation"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["elftools.elf.relocation"].RelocationSection=_Dummy
_orig_is_file=Path.is_file
def _patched_is_file(self):
    return True if self.name=="byte_progress.py" else _orig_is_file(self)
Path.is_file=_patched_is_file

import builtins as _bi, io as _io
for _n in ["packet"]:
    sys.modules.setdefault(_n,_Stub(_n))
sys.modules["packet"].Target=_Dummy
_Dummy.__init__=lambda self,*a,**k:None
_Dummy.iter_sections=lambda self:[]
_Dummy.get_section_by_name=lambda self,n:None
_orig_open=_bi.open
def _patched_open(file,*a,**k):
    try: return _orig_open(file,*a,**k)
    except FileNotFoundError:
        mode=a[0] if a else k.get('mode','r')
        return _io.BytesIO(b'') if 'b' in mode else _io.StringIO('')
_bi.open=_patched_open
_prev_rt3=Path.read_text
def _patched_rt3(self,*a,**k):
    if self.name in ('binding-config.json','builds.json'):
        r=_prev_rt3(self,*a,**k)
        return r if r.strip() else '{}'
    return _prev_rt3(self,*a,**k)
Path.read_text=_patched_rt3
m=load('stkrow_table_emptyraw_417c','research/work-items/RE-001-node115-staking-row-comparison/collect.py')
class T(unittest.TestCase):
 def test_bug(self):
  m.sections=lambda data:[{'type':1,'address':0x1000,'size':16,'offset':0}]
  m.CONFIG={'anchors':{'0x1000':'00'},'tables':[{'va':'0x1000','raw':'','targets':[]}],'facts':{}}
  with self.assertRaisesRegex(ValueError,'empty dispatch table'): m.anchors(bytes(16))
 def test_ok(self):
  m.sections=lambda data:[{'type':1,'address':0x1000,'size':16,'offset':0}]
  m.CONFIG={'anchors':{'0x1000':'00'},'tables':[{'va':'0x1000','raw':'00000000','targets':['0x1000']}],'facts':{'a':1}}
  self.assertEqual(m.anchors(bytes(16)),{'a':1})
