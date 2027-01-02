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
m=grab('research/work-items/RE-001-node115-part-foundation-30-proof/verify.py',"reachable","dest")
m.ENTRY=0x1000; m.cs=types.SimpleNamespace(CS_OP_IMM=2,CS_GRP_JUMP=1)
def ins(mn,imm=None):
 return types.SimpleNamespace(mnemonic=mn,size=1,operands=[types.SimpleNamespace(type=2,imm=imm)],group=lambda g: mn.startswith("j"))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(AssertionError): m.reachable({0x1000:ins("jmp",0x1001)})
 def test_ok(self): self.assertEqual(m.reachable({0x1000:ins("ret")}),{0x1000})
