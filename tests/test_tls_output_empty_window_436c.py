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
m=grab('research/work-items/RE-001-node115-tls-context-output/verify.py',"main")
def fixture(windows):
 td=tempfile.TemporaryDirectory(); root=Path(td.name)
 (root/'hl-node').write_bytes(b'AB'); (root/'excerpts.objdump.txt').write_text('5ce0207 5ce023f 5ce06a0')
 m.__file__=str(root/'verify.py'); m.TARGET=root/'hl-node'
 m.SHA=hashlib.sha256(b'AB').hexdigest(); m.DATA=dict(sha256=m.SHA,windows=windows)
 return td
class T(unittest.TestCase):
 def test_bug(self):
  td=fixture([dict(va='0x1000',bytes='41'),dict(va='0x1001',bytes=''),dict(va='0x1001',bytes='42')]); self.addCleanup(td.cleanup)
  with self.assertRaisesRegex(AssertionError,"empty window"): m.main()
 def test_ok(self):
  td=fixture([dict(va='0x1000',bytes='41'),dict(va='0x1001',bytes='42'),dict(va='0x1000',bytes='4142')]); self.addCleanup(td.cleanup)
  m.main()
