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
m=grab('research/work-items/RE-001-tablecache-tombstone-consumers-115/verify.py',('va2off',))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.va2off(0x1000,[('.text',0x1000,0x100,0x10),('.data',0x1000,0x200,0x10)])
 def test_ok(self):
  self.assertEqual(m.va2off(0x1000,[('.text',0x1000,0x100,0x10)]),0x100)
