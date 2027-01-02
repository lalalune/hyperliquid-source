import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-004-node115-schedule-request/verify.py',('defined',))
class T(unittest.TestCase):
 def test_bug(self):
  parsed=[(None,None,None,[('a',2,1,0,0)])]
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.defined(parsed,'missing')
 def test_ok(self):
  parsed=[(None,None,None,[('a',2,1,7,0)])]
  self.assertEqual(m.defined(parsed,'a')[1:],(1,7))
