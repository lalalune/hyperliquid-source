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
m=grab('research/work-items/RE-004-node115-fees-solvency-leaf/verify.py',('fde_parts', 'uleb', 'need'))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'fde offset'):
   m.fde_parts(bytes(32),-16)
 def test_ok(self):
  sec=bytearray(32)
  struct.pack_into('<II',sec,0,20,4)
  self.assertEqual(m.fde_parts(bytes(sec),0)[1:],(17,0,''))
