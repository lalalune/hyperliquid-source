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
m=grab('research/work-items/RE-002-parsed-symbol-heapsort-115/verify.py',('binding_check',))
class _C:
 BINDINGS={}
 @staticmethod
 def require(cond,msg):
  if not cond: raise ValueError(msg)
m.c=_C
class _Im:
 def __init__(s,ss): s.ss=ss; s.b=b''
class T(unittest.TestCase):
 def test_bug(self):
  im=_Im([{'name':'.rela.dyn','size':0,'offset':0},{'name':'.rela.dyn','size':0,'offset':0}])
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.binding_check(im)
 def test_ok(self):
  im=_Im([{'name':'.rela.dyn','size':0,'offset':0}])
  m.binding_check(im)
