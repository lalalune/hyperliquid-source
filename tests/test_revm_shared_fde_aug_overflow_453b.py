import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(Any=object, struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-002-i11389-revm-shared-call-helper/verify.py',('fde_parts', 'uleb'))
def sec(ln):
 s=bytearray(64); s[9:12]=b'zR\x00'; struct.pack_into('<II',s,32,28,36); s[48]=ln; s[51:54]=b'\x01\x02\x03'; return bytes(s)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'augmentation length'):
   m.fde_parts(sec(100),32)
 def test_ok(self):
  self.assertEqual(m.fde_parts(sec(2),32)[0],b'\x01\x02\x03')
  self.assertEqual(m.fde_parts(sec(2),32)[3],'zR')
