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
m=grab('research/work-items/RE-004-spot-scale-115/verify.py',('location',))
m.objects=types.SimpleNamespace(relocations=lambda o,s:[(0,1,None,0,0,-5 if s=='bad' else 0)])
SEC=struct.pack('<QQII',0,19,1,1)
OBJ=types.SimpleNamespace(data={'bad':SEC,'good':SEC,'.rodata':b'l1/src/spot_meta.rs'},sections=[{'name':'.rodata'}])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'outside section'):
   m.location(OBJ,'bad')
 def test_ok(self):
  self.assertEqual(m.location(OBJ,'good'),['l1/src/spot_meta.rs',1,1])
