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
m=grab('research/work-items/RE-004-node115-token-display-name-421b2e0/verify.py',('read_va',))
SEC={'offset':100,'address':0x1000,'size':16}
DATA=bytes(range(200))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'read outside section'):
   m.read_va(DATA,SEC,0x900,4)
 def test_ok(self):
  self.assertEqual(m.read_va(DATA,SEC,0x1000,4),DATA[100:104])
