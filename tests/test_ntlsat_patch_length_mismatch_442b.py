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
m=grab('research/work-items/RE-004-node115-ntl-saturating-sum-294bcd0/verify.py',('patch', 'require', 'CheckError'))
class _Im:
 data=bytearray(b'ABCD')
 def locate(s,va,n,stage): return 0
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(m.CheckError):
   m.patch(_Im(),0x1000,b'XY',b'A')
 def test_ok(self):
  im=_Im(); m.patch(im,0x1000,b'XY',b'AB'); self.assertEqual(bytes(im.data),b'XYCD')
