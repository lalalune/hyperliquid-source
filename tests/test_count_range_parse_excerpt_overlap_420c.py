import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-count-range-destroy-115/verify.py',"parse_excerpt")
m.LINE_RE=re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"overlapping instruction"):
   m.parse_excerpt(" 1000:\t90 90\tnop\n 1001:\t90\tnop")
 def test_ok(self):
  self.assertEqual(m.parse_excerpt(" 1000:\t90 90\tnop\n 1002:\t90\tnop"),[(0x1000,b"\x90\x90"),(0x1002,b"\x90")])
