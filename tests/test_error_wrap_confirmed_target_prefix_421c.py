import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-error-wrap-dispatch-50df400-115/census.py',"confirmed")
m.LINE_RE=re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$"); m.BINARY=Path("bin")
class Sub:
 out=""
 @staticmethod
 def run(*a,**k): return type("R",(),{"stdout":Sub.out})()
m.subprocess=Sub
class T(unittest.TestCase):
 def test_bug(self):
  Sub.out=" 1000:\te8 00\tcall abc0 <f>"
  self.assertFalse(m.confirmed(0x1000,"call",0xabc))
 def test_ok(self):
  Sub.out=" 1000:\te8 00\tcall abc <f>"
  self.assertTrue(m.confirmed(0x1000,"call",0xabc))
