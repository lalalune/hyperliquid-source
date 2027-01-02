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
m=grab('research/work-items/RE-002-i11364-unwind-sweep-w2/verify.py',('combined_prior',))
class D:
 def __init__(s,t): s.t=t
 def __truediv__(s,o): return s
 def read_text(s): return s.t
m.RANK=('equal','padding')
H='start\tresult\n'
E=D('start\tp\t-\tresult\trecord\n')
class T(unittest.TestCase):
 def test_bug(self):
  m.BULK=D(H+'1000\tequal\n1000\tpadding\n'); m.BV=E; m.W1=E
  with self.assertRaisesRegex(ValueError,'duplicate bulk row'):
   m.combined_prior()
 def test_ok(self):
  m.BULK=D(H+'1000\tequal\n'); m.BV=E; m.W1=E
  self.assertEqual(m.combined_prior(),{0x1000:'equal'})
