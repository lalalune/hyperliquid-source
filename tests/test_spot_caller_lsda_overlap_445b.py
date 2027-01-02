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
m=grab('research/work-items/RE-004-node115-spot-amount-caller/verify.py',('require', 'decode_lsda'))
class Img:
 def __init__(self,raw): self.raw=raw
 def get(self,a,n): return self.raw[:n]
FACT={'address':'0x1000','length':12,'base':'0x1000','end':'0x1010'}
def raw(second): return bytes([255,255,1,8,0,4,0,0,second,4,0,0])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.decode_lsda(Img(raw(2)),FACT)
 def test_ok(self):
  out=m.decode_lsda(Img(raw(4)),FACT)
  self.assertEqual(len(out),2)
