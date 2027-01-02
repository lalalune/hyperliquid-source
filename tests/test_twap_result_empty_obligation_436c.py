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
m=grab('research/work-items/RE-001-node115-twap-result-projection/verify.py',"observe")
class FakeImage:
 def __init__(self,data): self.data=data; self.sections=[]
 def relocs(self): return {}
 def get(self,va,n): return bytes(n)
m.require=eval(REQ); m.Image=FakeImage; m.eh_frame_records=lambda data,secs:(None,[])
m.BODIES={}; m.SLOTS={}; m.IMPORTS={}; m.LITERALS={}
m.sha=lambda data: hashlib.sha256(data).hexdigest()
def fixture(ob):
 td=tempfile.TemporaryDirectory(); m.PACKET=Path(td.name)
 (m.PACKET/'obligations.json').write_text(json.dumps(ob)); return td
class T(unittest.TestCase):
 def test_bug(self):
  td=fixture(dict(x=dict(va='0x1000',end='0x1000',bytes=''))); self.addCleanup(td.cleanup)
  with self.assertRaisesRegex(ValueError,"instruction obligation"): m.observe(b'x',exports=False)
 def test_ok(self):
  td=fixture(dict(x=dict(va='0x1000',end='0x1001',bytes='00'))); self.addCleanup(td.cleanup)
  self.assertEqual(m.observe(b'x',exports=False)['obligations'],1)
