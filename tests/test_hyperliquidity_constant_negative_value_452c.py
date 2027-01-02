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
m=grab('research/work-items/RE-001-hyperliquidity-1a5d780/verify.py',"constant")

sym={'st_shndx':1,'st_value':-4,'st_size':4}
obj=types.SimpleNamespace(st=types.SimpleNamespace(get_symbol_by_name=lambda name:[sym]),relocs={},bytes=lambda i:b'0123456789')
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaises(AssertionError,lambda:m.constant([obj],'sym'))
 def test_ok(self):
  sym['st_value']=2; self.assertEqual(m.constant([obj],'sym'),b'2345')
