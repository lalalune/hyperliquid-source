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
m=grab('research/work-items/RE-001-node115-position-risk-candidate-scan/verify.py',('require', 'Overlay'))
class Im:
 sections=[]
 def get(s,a,z): return b'x'*z
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'empty overlay'):
   m.Overlay(Im(),0x1000,b'')
 def test_ok(self):
  self.assertEqual(m.Overlay(Im(),0x1000,b'y').get(0x1000,1),b'y')
