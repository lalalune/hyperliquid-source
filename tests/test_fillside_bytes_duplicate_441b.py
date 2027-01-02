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
m=grab('research/work-items/RE-004-node115-fill-side-events-115/verify.py',('check_static',))
m.FDES={}
m.SLOTS={}
m.BYTES=[(0x1000,'aa','x'),(0x1000,'aa','x')]
def _req(c,msg):
 if not c: raise AssertionError(msg)
m.require=_req
class _Im:
 blob=b'\xaa'*16
 def offset(s,va): return 0
 def relative(s): return {}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError):
   m.check_static(_Im())
 def test_ok(self):
  m.BYTES=[(0x1000,'aa','x')]
  with self.assertRaises(AssertionError):
   m.check_static(_Im())
