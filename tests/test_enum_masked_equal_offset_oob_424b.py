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
m=grab('research/work-items/RE-001-node115-foundation-enum-stream-drop/verify.py',('masked_equal',))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'mask offset'):
   m.masked_equal(b'abcd',[-4],b'abcd')
  with self.assertRaisesRegex(ValueError,'mask offset'):
   m.masked_equal(b'abcd',[1],b'abcd')
 def test_ok(self):
  self.assertTrue(m.masked_equal(b'abcd',[0],b'wxyz'))
  self.assertFalse(m.masked_equal(b'abcde',[0],b'wxyzf'))
