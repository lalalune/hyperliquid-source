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
m=grab('research/work-items/RE-004-i3908-assets-token-genesis-ser/verify.py',('portable',))
def node(declared):
 raw=bytearray(24); struct.pack_into('<Q',raw,8,declared)
 p=b'/build/crate-1.0/src/lib.rs'
 return [bytes(raw).hex(),[[0,[p.hex(),[]]]]]
class T(unittest.TestCase):
 def test_bug(self):
  n=node(999)
  self.assertEqual(m.portable(n),n)
 def test_ok(self):
  n=node(len(b'/build/crate-1.0/src/lib.rs'))
  r=m.portable(n)
  self.assertNotEqual(r,n)
  self.assertIn('crate/src/lib.rs',bytes.fromhex(r[1][0][1][0]).decode())
