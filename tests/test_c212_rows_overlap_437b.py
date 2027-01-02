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
m=grab('research/work-items/RE-001-node115-return-tag-family-c212-c217/verify.py',('rows',))
class _F:
 def __init__(s,t): s.t=t
 def __truediv__(s,o): return _F(s.t)
 def read_text(s): return s.t
m.PACKET=_F(' 100: 48 83\n 101: c3\n')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.rows()
 def test_ok(self):
  m.PACKET=_F(' 100: 48 83\n 102: c3\n'); self.assertEqual(sorted(m.rows()),[0x100,0x102])
