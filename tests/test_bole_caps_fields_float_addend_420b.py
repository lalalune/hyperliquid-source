import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-001-node115-bole-three-attempts-with-caps/verify.py',('need', 'fields'))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'addend must be an integer'):
   m.fields([(0,2,1.5,'x')])
 def test_ok(self):
  self.assertEqual(m.fields([(0,2,-4,'x')]),[dict(offset=0,kind=2,addend=-4)])
