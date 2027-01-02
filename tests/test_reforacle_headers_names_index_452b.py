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
m=grab('research/work-items/RE-002-i11389-p12-reforacle-change-json/verify.py',('headers',))
def mk(names):
 d=bytearray(256)
 struct.pack_into('<Q',d,40,128)
 struct.pack_into('<HH',d,60,1,names)
 struct.pack_into('<IIQQQQIIQQ',d,128,0,0,0,0,200,0,0,0,0,0)
 d[200:205]=b'name\0'
 return bytes(d)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'name-table index out of range'):
   m.headers(mk(1))
 def test_ok(self):
  self.assertEqual(m.headers(mk(0))[0][0],'name')
