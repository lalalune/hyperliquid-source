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

for _n,_a in [("bole_rate115",{"EvidenceError":_ToolError,"Halt":_ToolError,"Panicked":_ToolError,"MASK":{1:0xFF,2:0xFFFF,4:0xFFFFFFFF,8:(1<<64)-1},"RAX":0,"RCX":1,"RDX":2,"RSI":3,"RDI":4,"R8":5,"R9":6,"HEAP_BASE":0x100000,"MARK_BASE":0x200000,"decode_range":lambda *a:[],"edits_for":lambda *a:[],"load_image":lambda *a:None,"SHA256":"0"*64}),("re11_transient_storage115",{"BINARY":Path("/tmp"),"SHA256":"0"*64,"M64":(1<<64)-1,"M256":(1<<256)-1,"ToolError":_ToolError,"Boundary":_ToolError,"fail":lambda *a:(_ for _ in ()).throw(_ToolError(*a)),"decode":lambda *a:None}),("capstone.x86",{"X86_OP_IMM":1,"X86_OP_MEM":2,"X86_REG_RIP":3})]:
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
for _n in ['foundation_libstdcxx_abi']:
 _m=types.ModuleType(_n); _m.__getattr__=lambda k:0; sys.modules[_n]=_m
m=load('re002_node115_versioned_imports')
import struct
class T(unittest.TestCase):
 def _run(self,count):
  dyn=b'\0liba.so\0GLIBC_2.39\0libb.so\0GLIBCXX_3.4.30\0sym\0'
  off=lambda s: dyn.index(s)
  data=bytearray(512); data[:len(dyn)]=dyn; vr=128
  struct.pack_into('<HHIII',data,vr,1,1,off(b'liba.so'),16,32)
  struct.pack_into('<IHHII',data,vr+16,0,0,2,off(b'GLIBC_2.39'),0)
  struct.pack_into('<HHIII',data,vr+32,1,1,off(b'libb.so'),16,0)
  struct.pack_into('<IHHII',data,vr+48,0,0,2,off(b'GLIBCXX_3.4.30'),0)
  struct.pack_into('<IBBHQQ',data,256,off(b'sym'),0x12,0,0,0,0)
  struct.pack_into('<H',data,320,2)
  secs={'.dynstr':{'offset':0,'size':len(dyn),'addr':0},'.gnu.version_r':{'offset':vr,'size':64,'addr':0x4000},'.dynsym':{'offset':256,'size':24,'addr':0x5000},'.gnu.version':{'offset':320,'size':2,'addr':0x6000}}
  class Elf: pass
  elf=Elf(); elf.DT_VERNEED=0x6ffffffe
  elf.VERNEED=struct.Struct('<HHIII'); elf.VERNAUX=struct.Struct('<IHHII'); elf.SYM=struct.Struct('<IBBHQQ')
  def need(c,msg):
   if not c: raise ValueError(msg)
  elf.need=need
  elf.read_elf_sections=lambda d: secs
  elf.single_section=lambda s,n: s[n]
  elf.read_dynamic=lambda d,s:{'values':{elf.DT_VERNEED:0x4000}}
  elf.read_version_need=lambda d,s,dyn,text:{'count':count,'indices':{2}}
  elf.read_symbols=lambda d,s,dyn,idx:{'symbols':1}
  old=m.elf; m.elf=elf
  try: return m.derive(bytes(data))
  finally: m.elf=old
 def test_bug(self):
  with self.assertRaises(ValueError): self._run(2)
 def test_ok(self):
  r=self._run(1)
  self.assertEqual(r['imports'][0]['library'],'liba.so')
  self.assertEqual(r['imports'][0]['version'],'GLIBC_2.39')
