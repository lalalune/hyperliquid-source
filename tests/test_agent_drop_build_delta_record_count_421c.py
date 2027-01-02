import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-agent-drop-3be847a/census.py',"build_delta")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"expected exactly one record"): m.build_delta([],"b","c")
 def test_ok(self):
  with self.assertRaisesRegex(ValueError,"expected exactly one record"): m.build_delta([{},{}],"b","c")
