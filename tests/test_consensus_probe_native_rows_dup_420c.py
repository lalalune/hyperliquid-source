import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-consensus-candidate-control-probe-115/collect.py',"native_rows")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"native rows not increasing"):
   m.native_rows(" 1000: 90 \n 1000: 90 \n")
 def test_ok(self):
  self.assertEqual(m.native_rows(" 1000: 90 \n 1001: 90 \n"),[(0x1000,b"\x90"),(0x1001,b"\x90")])
