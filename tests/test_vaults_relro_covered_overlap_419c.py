import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-i3925-vaults-relro/census.py',"covered")
m.cov=[(0,100,"a"),(50,60,"b")]; m.starts=[0,50]
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.covered(70),(0,100,"a"))
 def test_ok(self):
  self.assertEqual(m.covered(55),(50,60,"b"))
  self.assertIsNone(m.covered(200))
