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
m=grab('research/work-items/RE-001-node115-portfolio-simulation-balances/verify.py',('require', 'dynamic_symbol'))
class Im:
 sections=[dict(name='.dynsym',offset=0,size=24),dict(name='.dynstr',offset=24,size=4)]
 data=struct.pack('<IBBHQQ',3,0,0,0,0,0)+b'abc\0'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'empty dynamic symbol'):
   m.dynamic_symbol(Im(),0)
 def test_ok(self):
  Im.data=struct.pack('<IBBHQQ',0,0,0,0,0,0)+b'abc\0'
  self.assertEqual(m.dynamic_symbol(Im(),0)['name'],'abc')
