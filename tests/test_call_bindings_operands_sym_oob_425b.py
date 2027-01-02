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
m=grab('research/work-items/RE-001-node115-foundation-map-call-bindings/verify.py',('Build',))
def _mk(symidx):
 b=m.Build.__new__(m.Build)
 b.data={'.rela.text':struct.pack('<QQq',0,(symidx<<32)|4,-4)}
 b.symbols=[('a','.text',0)]
 return b
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'relocation symbol index'):
   list(_mk(5).operands('.text'))
 def test_ok(self):
  self.assertEqual(list(_mk(0).operands('.text')),[(0,4,-4,('a','.text',0))])
