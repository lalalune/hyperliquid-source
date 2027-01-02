import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-backslash-root-prefix-141c3a0-115/verify.py',"check_model_tests","fail")
class T(unittest.TestCase):
 def setup(self,out):
  m.ROOT=Path("."); m.subprocess=types.SimpleNamespace(run=lambda *a,**k: types.SimpleNamespace(stdout=out))
 def test_bug(self):
  self.setup("not all checks pass\n")
  with self.assertRaises(AssertionError): m.check_model_tests()
 def test_ok(self):
  self.setup("all checks pass\n"); m.check_model_tests()
