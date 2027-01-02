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
m=grab('research/work-items/RE-001-node115-reset-recent-ois-run/verify.py',"measure")
def req(v,msg):
 if not v: raise ValueError(msg)
m.require=req; m.digest=lambda b:hashlib.sha256(b).hexdigest()
m.compare=lambda c,t,r:{"relocation_qualified":True}
m.CONSTANT="constant"; m.DESTINATIONS={}
image=types.SimpleNamespace(ends={0x1000:0x1004},body=lambda s:b"ABCD",destination=lambda s,f:0)
rec={"start":0x1000,"end":0x1004,"source_offset":0,"source_body_sha256":hashlib.sha256(b"ABCD").hexdigest(),"relocations":[]}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"duplicated"): m.measure(image,[rec,dict(rec)],b"ABCD")
 def test_ok(self):
  self.assertEqual(m.measure(image,[rec],b"ABCD")["functions"],1)
