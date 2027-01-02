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
m=grab('research/work-items/RE-001-node115-part-foundation-29-proof/verify.py',"dot_edge")
def ins(mn,op,imm=0): return types.SimpleNamespace(mnemonic=mn,op_str=op,operands=[types.SimpleNamespace(imm=imm)])
class T(unittest.TestCase):
 def test_bug(self):
  m.md=types.SimpleNamespace(disasm=lambda d,a:[ins("cmp","byte ptr [rsi], 0x2e")])
  with self.assertRaises(AssertionError): m.dot_edge(b"\x80\x3e\x2e")
 def test_ok(self):
  m.md=types.SimpleNamespace(disasm=lambda d,a:[ins("cmp","byte ptr [rsi], 0x2e"),ins("je","x",0x5c8e868)])
  self.assertTrue(m.dot_edge(b"\x80\x3e\x2e\x74\x05"))
