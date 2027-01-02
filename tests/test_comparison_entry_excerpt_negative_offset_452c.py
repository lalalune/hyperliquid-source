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
m=grab('research/work-items/RE-001-i3906-a-comparison-entry/verify.py',"check_excerpt")
def chk(ok,msg):
 if not ok: raise ValueError(msg)
m.check=chk
m.digest=lambda b:hashlib.sha256(b).hexdigest()
m.shared=types.SimpleNamespace(compare=lambda a,b,r:{'relocation_qualified':True})
node=types.SimpleNamespace(body=lambda pc:b'ABCD')
data=b'0123456789ABCD'
row={'start':0x1000,'end':0x1004,'source_offset':-4,'source_body_sha256':hashlib.sha256(b'ABCD').hexdigest(),'target_body_sha256':hashlib.sha256(b'ABCD').hexdigest(),'relocations':[]}
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaisesRegex(ValueError,'excerpt extent',lambda:m.check_excerpt(node,row,data))
 def test_ok(self):
  row['source_offset']=10; m.check_excerpt(node,row,data)
