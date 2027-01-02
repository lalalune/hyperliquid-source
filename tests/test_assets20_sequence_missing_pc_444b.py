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
m=grab('research/work-items/RE-004-node115-part-assets-20-proof/verify.py',('check', 'sequence'))
class Ins:
 mnemonic='ret'; op_str=''; size=1
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.sequence({}, 0x1000, 'ret')
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.sequence({0x1000:Ins()}, 0x1000, '')
 def test_ok(self):
  self.assertEqual(m.sequence({0x1000:Ins()}, 0x1000, 'ret'), 0x1001)
