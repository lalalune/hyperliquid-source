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
m=grab('research/work-items/RE-004-node115-volume-folds/verify.py',('lookup_bindings',))
m.DATA='.data'
m.ONCE_CALL=(4,'once',0,-4)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'flag offset'):
   m.lookup_bindings('EMPTY',('perp_user',0x1000),0x2000,0,0x3000,0x4000)
 def test_ok(self):
  rows=m.lookup_bindings('EMPTY',('perp_user',0x1000),0x2000,120,0x3000,0x4000)
  self.assertEqual(rows[1][3],116)
