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
m=grab('research/work-items/RE-004-node115-spot-quantity-heap-replay/verify.py',('spec',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
m.row=lambda c:bytes(40); m.push=lambda rows,entry,mut=frozenset():rows+[entry]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.spec({'heap':['00000','00000'],'entry':'00000','cap':1})
 def test_ok(self):
  out=m.spec({'heap':['00000'],'entry':'00000','cap':1})
  self.assertEqual(out[1:],(4,True))
