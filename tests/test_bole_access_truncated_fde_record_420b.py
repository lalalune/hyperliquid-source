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
m=grab('research/work-items/RE-001-node115-bole-access-451d1c0/verify.py',('need', 'instructions'))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'truncated FDE'):
   m.instructions(bytes(16)+bytes([10])+b'ab')
 def test_ok(self):
  self.assertEqual(m.instructions(bytes(17)+b'\x01\x02\x00\x00'),b'\x01\x02')
