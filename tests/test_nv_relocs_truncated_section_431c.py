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
m=grab('research/work-items/RE-001-node115-nv-stream-execution-wait-loop/verify.py',"Image","require")
class T(unittest.TestCase):
 def img(self,data,size):
  o=m.Image.__new__(m.Image); o.data=data; o.sections=[{'name':'.rela.dyn','offset':0,'size':size}]; return o
 def test_bug(self):
  with self.assertRaises(ValueError): self.img(b"\x00"*10,24).relocs()
 def test_ok(self): self.assertEqual(self.img(struct.pack("<QQq",0x1000,8,0x2000),24).relocs(),{0x1000:(8,0x2000,0)})
