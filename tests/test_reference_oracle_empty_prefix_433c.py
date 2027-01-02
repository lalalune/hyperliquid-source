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
m=grab('research/work-items/RE-001-node115-reference-oracle-persistence/verify.py',"require","call_candidates")
def img():
 return types.SimpleNamespace(sections=[{"name":".text","offset":0,"size":16,"address":0x1000}],data=b"\xe8\x00\x00\x00\x00"+b"\x90"*11)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"empty"): m.call_candidates(img(),0x1005,b"")
 def test_ok(self):
  self.assertEqual(m.call_candidates(img(),0x1005,b"\xe8"),[0x1000])
