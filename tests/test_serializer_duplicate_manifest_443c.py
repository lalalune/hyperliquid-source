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
m=grab('research/work-items/RE-001-serializer-115/verify.py',"check_manifest","check","sha256_file")
td=tempfile.TemporaryDirectory(); packet=Path(td.name); m.PACKET=packet; m.FAILURES=[]
(packet/'a.txt').write_text('x'); d=hashlib.sha256(b'x').hexdigest()
def build(extra=()):
 m.FAILURES=[]; (packet/'MANIFEST.sha256').write_text('\n'.join(list(extra)+[f'{d}  a.txt'])+'\n')
class T(unittest.TestCase):
 def test_bug(self):
  build(extra=['0'*64+'  a.txt']); m.check_manifest(); self.assertIn('manifest',m.FAILURES)
 def test_ok(self):
  build(); m.check_manifest(); self.assertEqual(m.FAILURES,[])
