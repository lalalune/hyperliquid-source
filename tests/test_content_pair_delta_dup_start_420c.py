import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-content-pair-order-3b7a1f0/census.py',"build_delta")
m.HERE=Path("packet"); m.WINDOW_PREFIX="w-"
def rec(end): return dict(start=0x1000,end=end,name="a",target_body_sha256="t",source_offset=0,source_body_sha256="s")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"duplicate record start"): m.build_delta([rec(0x1010),rec(0x1020)],"b","c")
 def test_ok(self):
  self.assertEqual([w["id"] for w in m.build_delta([rec(0x1010)],"b","c")["windows"]],["w-1000"])
