import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/census.py',"same_body")
class T(unittest.TestCase):
 def target(self,data):
  return type("T",(),{"fde":{0x1000:0x1008},"read":lambda self,a,n:data})()
 def test_bug(self):
  self.assertFalse(m.same_body(self.target(b"abcd"),("f",b"abcdefgh",[]),0x1000))
 def test_ok(self):
  self.assertTrue(m.same_body(self.target(b"abcdefgh"),("f",b"abcdefgh",[]),0x1000))
