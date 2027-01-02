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
m=grab('research/work-items/RE-001-record-fill-115/verify.py',"check_digest")
td=tempfile.TemporaryDirectory(); p=Path(td.name); (p/'bin').write_bytes(b'x'); (p/'provenance').mkdir()
m.BINARY=p/'bin'; m.ROOT=p; m.DIGEST=hashlib.sha256(b'x').hexdigest(); m.fail=lambda msg:(_ for _ in ()).throw(AssertionError(msg))
def prov(n):
 e=[dict(path='artifacts/node/115/hl-node',sha256=m.DIGEST)]*n
 (p/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=e)))
class T(unittest.TestCase):
 def test_bug(self):
  prov(2); self.assertRaisesRegex(AssertionError,'provenance',m.check_digest)
 def test_ok(self):
  prov(1); m.check_digest()
