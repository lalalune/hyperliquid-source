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
m=grab('research/work-items/RE-001-tree-teardown-hook-115/verify.py',('frame_ranges', 'fail'))
class _R: stdout='pc=def..abc\n'
class _S:
 @staticmethod
 def run(*a,**k): return _R()
m.subprocess=_S; m.BINARY='x'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.frame_ranges()
 def test_ok(self):
  _R.stdout='pc=abc..def\n'; self.assertEqual(m.frame_ranges(),[(0xabc,0xdef)])
