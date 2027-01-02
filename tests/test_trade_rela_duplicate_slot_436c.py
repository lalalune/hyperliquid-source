import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x,types=types,tempfile=tempfile,HERE=Path('/nonexistent'),ROOT=Path('/nonexistent'))
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
REQ="lambda v,msg: (_ for _ in ()).throw(ValueError(msg)) if not v else None"
m=grab('research/work-items/RE-001-node115-trade-dir-override-45295b0/verify.py',"find_rela_dyn_map")
SECS={'.rela.dyn':dict(offset=0,size=48),'.dynsym':dict(offset=48,size=24),'.dynstr':dict(offset=72,size=4)}
def data(second):
 return struct.pack('<QQq',0x5000,8,0x6000)+struct.pack('<QQq',second,8,0x7000)+bytes(24)+b'foo\0'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"duplicate relocation slot"): m.find_rela_dyn_map(data(0x5000),SECS)
 def test_ok(self):
  self.assertEqual(m.find_rela_dyn_map(data(0x5008),SECS),{0x5000:0x6000,0x5008:0x7000})
