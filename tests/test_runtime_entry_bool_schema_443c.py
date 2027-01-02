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
m=grab('research/work-items/RE-001-runtime-entry-115/verify.py',"verify_archive")
import gzip,base64
m.gzip=gzip; m.base64=base64
def req(cond,msg):
 if not cond: raise AssertionError(msg)
m.c=types.SimpleNamespace(require=req,digest=lambda b:hashlib.sha256(b).hexdigest(),unique=lambda pairs:dict(pairs))
td=tempfile.TemporaryDirectory(); p=Path(td.name)/'a.gz'
def write(schema): p.write_bytes(gzip.compress(json.dumps(dict(schema=schema,streams=[])).encode()))
class T(unittest.TestCase):
 def test_bug(self):
  write(True); self.assertRaises(AssertionError,lambda:m.verify_archive(p))
 def test_ok(self):
  write(1); self.assertEqual(m.verify_archive(p),{'streams':0,'raw_bytes':0})
