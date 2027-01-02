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
m=grab('research/work-items/RE-001-i3906-a-entry-replacement/verify.py',"source_image")
def chk(ok,msg):
 if not ok: raise ValueError(msg)
m.check=chk
m.Image=lambda path:types.SimpleNamespace()
state={}
m.subprocess=types.SimpleNamespace(check_output=lambda cmd,text=True:state['out'])
class T(unittest.TestCase):
 def test_bug(self):
  state['out']='1000 4 t foo\n1000 4 t bar\n'; self.assertRaisesRegex(ValueError,'duplicate symbol',lambda:m.source_image('x.o'))
 def test_ok(self):
  state['out']='1000 4 t foo\n2000 4 t bar\n'; self.assertEqual(m.source_image('x.o').names,{0x1000:'foo',0x2000:'bar'})
