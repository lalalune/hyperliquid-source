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
m=grab('research/work-items/RE-001-node115-funding-rate-44d8590/verify.py',('sections_by_name',))
m.sections=lambda data: [{'name':'.text','v':1},{'name':'.text','v':2}]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate section'):
   m.sections_by_name(b'x')
 def test_ok(self):
  m.sections=lambda data: [{'name':'.text','v':1},{'name':'.data','v':2}]
  self.assertEqual(m.sections_by_name(b'x')['.data']['v'],2)
