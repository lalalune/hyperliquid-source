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
m=grab('research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-polls-3922/verify.py',"rows","decode")
m.HEADER='h'; m.BYTES=('cfa','cie','lsda')
m.unwind=types.SimpleNamespace(FIELDS=(),require=lambda ok,msg:(_ for _ in ()).throw(ValueError(msg)) if not ok else None,cause=lambda f,w:'equal')
m.frame_digest=lambda f:'d'
tgt=types.SimpleNamespace(fdes={0x1000:dict(end=0x1010)},frame=lambda s:{})
rec=dict(start=0x1000,end=0x1010,id='x',unwind=dict(compiled={},result='equal'))
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaisesRegex(AssertionError,'duplicate poll start',lambda:m.rows(tgt,[('p',rec),('q',rec)]))
 def test_ok(self):
  self.assertEqual(len(m.rows(tgt,[('p',rec)]).splitlines()),2)
