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
m=grab('research/work-items/RE-001-node115-foundation-lock-vec-scope/verify.py',('uleb',))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'uleb128'):
   m.uleb(b'\x80'*12,0)
  with self.assertRaisesRegex(ValueError,'uleb128'):
   m.uleb(b'\x80',0)
 def test_ok(self):
  self.assertEqual(m.uleb(b'\xe5\x8e\x26',0),(624485,3))
  self.assertEqual(m.uleb(b'\x00',0),(0,1))
