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
m=grab('research/work-items/RE-001-node115-time-lock-files/verify.py',"dynamic_symbol","require")
data=bytearray(64); struct.pack_into('<IBBHQQ',data,0,3,18,0,0,0,0); data[48:52]=b'foo\0'
img=types.SimpleNamespace(sections=[dict(name='.dynsym',offset=0,size=24),dict(name='.dynstr',offset=48,size=4)],data=bytes(data))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"empty dynamic symbol"): m.dynamic_symbol(img,0)
 def test_ok(self):
  struct.pack_into('<I',data,0,0); img.data=bytes(data)
  self.assertEqual(m.dynamic_symbol(img,0)['name'],'foo')
