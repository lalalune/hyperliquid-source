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
m=grab('research/work-items/RE-001-node115-rng-refill-emulation/verify.py',('chacha',))
m.M32=(1<<32)-1; m.M64=(1<<64)-1
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError):
   m.chacha([0]*8,[0]*4,-2)
 def test_ok(self):
  out,tail=m.chacha([0]*8,[0]*4,2)
  self.assertEqual(len(out),64)
