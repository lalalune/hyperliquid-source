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
m=grab('research/work-items/RE-004-deploy-drop-115/verify.py',('destinations',))
m.TABLES={}
m.CALLS={}
m.OUTER=999
m.RESUME=888
m.FREE=777
def rows(off):
 return {0x1000:dict(symbol='x',relocations=[dict(offset=off,kind=9,symbol='_rjem_sdallocx',addend=-4)])}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'relocation field extent'):
   m.destinations(None,rows(100),0x1000,bytes(8))
 def test_ok(self):
  t=struct.pack('<i',777-0x1000-4)+bytes(4)
  self.assertEqual(m.destinations(None,rows(0),0x1000,t),{'0':hex(777)})
