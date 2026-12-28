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

import hashlib,json,tempfile
from types import SimpleNamespace
m=load('varint_size_state_115_rust')
class T(unittest.TestCase):
 def setUp(self):
  self.tmp=Path(tempfile.mkdtemp())
  self.packet=self.tmp/'packet'; self.packet.mkdir()
  self.component=self.tmp/'component'; self.component.mkdir()
  (self.component/'lib.rs').write_text('    *counter = marked;\nmarked.checked_add(length - 1)\ncounter.checked_add(1)\nvalue < 251\n')
  (self.component/'target-smoke.tsv').write_bytes(b'x')
  (self.packet/'owners.json').write_bytes(b'{}')
  (self.packet/'native-controls.json').write_bytes(b'[]')
  self.freeze={'new115_source_exists':False,'input_sha256':hashlib.sha256(b'a\n').hexdigest(),'expected_sha256':hashlib.sha256(b'b\n').hexdigest(),'rows':1}
  (self.packet/'FREEZE.json').write_text(json.dumps(self.freeze))
 def _build(self,current,name):
  packet,tmp=self.packet,self.tmp
  class Fake:
   def check_output(self,argv,**kw): return 'rustc 1.94.1 (test)\n'
   def run(self,argv,**kw):
    argv=[str(a) for a in argv]
    if len(argv)>1 and argv[1].endswith('varint_size_state_115_freeze.py'):
     replay=Path(argv[2]); replay.mkdir()
     (replay/'owners.json').write_bytes(b'{}')
     (replay/'native-controls.json').write_bytes(b'[]')
     (replay/'FREEZE.json').write_text(json.dumps(current))
     (replay/'inputs.tsv').write_bytes(b'a\n')
     (replay/'expected.tsv').write_bytes(b'b\n')
     return SimpleNamespace(returncode=0,stdout='',stderr='')
    if argv[0].endswith('/driver'):
     return SimpleNamespace(returncode=0,stdout='x\n' if 'mutant-' in argv[0] else 'b\n',stderr='')
    if argv[0].endswith('/smoke'):
     return SimpleNamespace(returncode=1 if 'mutant-' in argv[0] else 0,stdout='',stderr='')
    if '-o' in argv: Path(argv[argv.index('-o')+1]).write_bytes(b'rlib')
    return SimpleNamespace(returncode=0,stdout='',stderr='')
  m.ROOT=tmp; m.PACKET=packet; m.COMPONENT=self.component; m.subprocess=Fake()
  out=tmp/name; m.build(Path('rustc'),out)
  return (out/'build-result.json').exists()
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'freeze differs: keys'):
   self._build(dict(self.freeze,extra_field=1),'out-bug')
 def test_ok(self):
  self.assertTrue(self._build(dict(self.freeze),'out-ok'))
