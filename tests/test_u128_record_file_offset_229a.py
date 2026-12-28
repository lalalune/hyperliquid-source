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
m=load('node115_u128_binary64')
class T(unittest.TestCase):
 def run_verify(self,file_offset):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td); packet=root/'packet'; packet.mkdir()
   body=b'B'*(m.END-m.START); data=bytearray(500); data[100:100+len(body)]=body; data=bytes(data)
   (root/'hl-node').write_bytes(data)
   fde={'fde':1,'cie':2,'start':m.START,'end':m.END,'lsda':None}
   record={'start':m.START,'end':m.END,'file_offset':file_offset,'historical_target_start':m.START,'fde':fde,'target_sha256':hashlib.sha256(data).hexdigest(),'body_sha256':hashlib.sha256(body).hexdigest(),'inputs_sha256':hashlib.sha256(b'i').hexdigest(),'expected_sha256':hashlib.sha256(b'e').hexdigest(),'raw_equal':True,'normalization_masks':[]}
   (packet/'records.json').write_text(json.dumps(record)); (packet/'official-body.bin').write_bytes(body); (packet/'inputs.tsv.gz').write_bytes(b'i'); (packet/'expected.tsv.gz').write_bytes(b'e')
   m.SHA=record['target_sha256']; m.TARGET=root/'hl-node'; m.PACKET=packet
   m.eh_frame_records=lambda d:(None,[dict(fde)])
   m.sections=lambda d:[{'flags':4,'type':1,'address':m.START,'size':m.END-m.START,'offset':100}]
   return m.verify()
 def test_bug(self):
  with self.assertRaises(ValueError): self.run_verify(999)
 def test_ok(self): self.assertEqual(self.run_verify(100)['file_offset'],100)
