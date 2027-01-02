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
m=grab('research/work-items/RE-004-node115-spot-quantity-event-replay/verify.py',('dynamic_symbol',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
class Img:
 named={'.dynsym':{'offset':0},'.dynstr':{'offset':24}}
 blob=struct.pack('<I',0)+bytes(20)+b'memcmp\x00'
 def relocations(self): return [(0x1000,6,0,Img.sym)]
class T(unittest.TestCase):
 def test_bug(self):
  Img.sym=99
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.dynamic_symbol(Img(),0x1000)
 def test_ok(self):
  Img.sym=0
  self.assertEqual(m.dynamic_symbol(Img(),0x1000),(6,'memcmp'))
