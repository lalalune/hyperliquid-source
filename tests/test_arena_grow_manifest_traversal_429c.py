import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-arena-grow-605d000-115/verify.py',"manifest")
class T(unittest.TestCase):
 def setup(self,rel,content):
  td=Path(tempfile.mkdtemp()); pkt=td/"pkt"; pkt.mkdir()
  (td/"outside.txt").write_bytes(content); (pkt/"inside.txt").write_bytes(content)
  (pkt/"MANIFEST.sha256").write_text(hashlib.sha256(content).hexdigest()+"  "+rel+"\n")
  m.P=str(pkt)
 def test_bug(self):
  self.setup("../outside.txt",b"x")
  with self.assertRaises(AssertionError): m.manifest()
 def test_ok(self):
  self.setup("inside.txt",b"x"); m.manifest()
