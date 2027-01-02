import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
src='research/work-items/RE-001-node115-part-foundation-32-proof/verify.py'
p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
tree=ast.parse(Path(p).read_text())
nodes=[n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=="block"]
g={}
exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(AssertionError): g["block"]({},0x1000,0x1001)
 def test_ok(self):
  i=types.SimpleNamespace(address=0x1000,size=1,bytes=b"\x90",mnemonic="nop",op_str="")
  g["block"]({0x1000:i},0x1000,0x1001)
