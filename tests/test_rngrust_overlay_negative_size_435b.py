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
m=grab('research/work-items/RE-001-node115-rng-refill-rust/verify.py',('Overlay',))
class Img:
 sections=[]
 def get(self,a,n): return bytes(n) if n>=0 else b''
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError):
   m.Overlay(Img(),0x1000,b'\x01').get(0x1000,-1)
 def test_ok(self):
  self.assertEqual(m.Overlay(Img(),0x1000,b'\x09').get(0x1000,2),b'\x09\x00')
