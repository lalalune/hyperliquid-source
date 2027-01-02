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
m=grab('research/work-items/RE-001-node115-foundation-liner/verify.py',"source_location")
td=tempfile.TemporaryDirectory(); p=Path(td.name)/'x.rs'; p.write_text('fn f() {}\npanic!(1)\n')
m.require=lambda ok,msg:(_ for _ in ()).throw(ValueError(msg)) if not ok else None
def mk(line,col):
 return types.SimpleNamespace(data={'s':struct.pack('<QQII',0,len(str(p)),line,col),'n':str(p).encode()},operands=lambda sec:[(0,1,0,(None,'n',0))])
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaisesRegex(ValueError,'source line',lambda:m.source_location(mk(0,1),'s'))
 def test_ok(self):
  self.assertEqual(m.source_location(mk(2,1),'s')[1:], [2,1])
