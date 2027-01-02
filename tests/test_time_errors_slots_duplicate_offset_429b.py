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
m=grab('research/work-items/RE-001-node115-foundation-time-errors/verify.py',('slots',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.code_symbol=lambda b,l,s: 'sym'
class Build:
 def operands(self,section):
  return [(0,1,0,('a','s',0)),(0,1,0,('b','s',0))]
class Img:
 def relative(self): return {0x1000:0x2000}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'slot offsets'):
   m.slots(Img(),Build(),'sec',0x1000,[0,0],[0x2000,0x2000])
 def test_ok(self):
  class One(Build):
   def operands(self,section): return [(0,1,0,('a','s',0))]
  self.assertEqual(m.slots(Img(),One(),'sec',0x1000,[0],[0x2000]),{0:(0x2000,'sym','s')})
