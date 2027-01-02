import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-default-name-115/census.py',"load_fdes")
class Fake:
 out=""
 @staticmethod
 def run(*a,**k): return type("R",(),{"stdout":Fake.out})()
m.subprocess=Fake
class T(unittest.TestCase):
 def test_bug(self):
  Fake.out="pc=2000..1000"
  with self.assertRaisesRegex(ValueError,"FDE end not after start"): m.load_fdes(Path("x"))
 def test_ok(self):
  Fake.out="pc=1000..2000"
  self.assertEqual(m.load_fdes(Path("x")),[(0x1000,0x2000)])
