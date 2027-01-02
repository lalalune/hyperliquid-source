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
m=grab('research/work-items/RE-004-node115-approve-builder-fee-emulation-115/verify.py',('expected', 'require'))
m.OK=1
m.TOO_MANY=2
class T(unittest.TestCase):
 def test_bug(self):
  rows=[(b'a'*20,100)]*11
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.expected(('x','deque',rows,b'b'*20,7))
 def test_ok(self):
  self.assertEqual(m.expected(('x','deque',[(b'a'*20,100)],b'b'*20,7)),(1,tuple(sorted([(b'a'*20,100),(b'b'*20,7)]))))
