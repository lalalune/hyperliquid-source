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
m=grab('research/work-items/RE-001-gossip-report-error-box-construction-115/verify.py',"binding_check")
def req(cond,msg):
 if not cond: raise ValueError(msg)
m.c=types.SimpleNamespace(require=req,BINDINGS={0x1000:7})
entry=struct.pack('<QQq',0x1000,8,7)
def im(secs,b=entry): return types.SimpleNamespace(ss=secs,b=b)
def sec(off=0,size=24): return dict(name='.rela.dyn',offset=off,size=size)
m.c.BINDINGS={0x1000:7,0x2000:9}
class T(unittest.TestCase):
 def test_bug(self):
  e2=struct.pack('<QQq',0x2000,8,9); self.assertRaisesRegex(ValueError,'out of order',lambda:m.binding_check(im([sec(size=48)],e2+entry)))
 def test_ok(self):
  e2=struct.pack('<QQq',0x2000,8,9); m.binding_check(im([sec(size=48)],entry+e2))
