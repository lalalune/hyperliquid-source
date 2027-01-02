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
m=grab('research/work-items/RE-004-node115-referral-total/verify.py',('bind',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
m.BINDINGS=[(2,'x',0x1000,-4)]
SYMS=[('x',0,0,0,0)]
def data(i): return {'.rela.text':struct.pack('<QQq',0,(i<<32)|2,-4)}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.bind(SYMS,data(5),'.text',bytes(8))
 def test_ok(self):
  out=m.bind(SYMS,data(0),'.text',bytes(8))
  self.assertEqual(out[0]['symbol_va'],0x1000)
