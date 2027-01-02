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
m=grab('research/work-items/RE-002-i11389-revm-inspect-log-units/verify.py',('resolve', 'need'))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'field offset'):
   m.resolve(None,0x1000,b'\x01\x00\x00\x00',{'offset':-4,'kind':2,'addend':0})
 def test_ok(self):
  self.assertEqual(m.resolve(None,0x1000,b'\x01\x00\x00\x00',{'offset':0,'kind':2,'addend':0}),(0x1001,None))
