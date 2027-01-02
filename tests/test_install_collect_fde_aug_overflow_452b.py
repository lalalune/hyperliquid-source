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
m=grab('research/work-items/RE-002-i11389-p20-install-collect/verify.py',('uleb', 'fde_parts'))
def mk(ln):
 sec=bytearray(64)
 struct.pack_into('<II',sec,16,24,12)
 sec[32]=ln
 sec[33:36]=b'\x01\x02\x03'
 return bytes(sec)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'augmentation past end of FDE'):
   m.fde_parts(mk(60),16)
 def test_ok(self):
  self.assertEqual(m.fde_parts(mk(2),16)[0],b'\x03')
