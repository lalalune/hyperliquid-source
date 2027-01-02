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
m=grab('research/work-items/RE-001-node115-foundation-supervision/verify.py',('table',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.STRING=0x111; m.DEBUG=0x222; m.RELEASE=0x333; m.SHIM=0x444
m.read=lambda im,dest,n: struct.pack('<QQQQ',0,32,8,0)
m.symbol=lambda b,n,sec: {'r':'rootR','s':'rootS'}[n]
ROOTS={0x333:'rootR',0x444:'rootS'}
class B:
 data={'s':struct.pack('<QQQQ',0,32,8,0)}
 def __init__(self,ops): self._ops=ops
 def operands(self,s): return self._ops
class Img:
 def relative(self): return {0x9000:0x333,0x9018:0x444}
class T(unittest.TestCase):
 def test_bug(self):
  ops=[(0,1,0,('r','sec',0)),(0,1,0,('r','sec',0)),(24,1,0,('s','sec',0))]
  with self.assertRaisesRegex(ValueError,'duplicate table slot'):
   m.table(Img(),B(ops),'s',0x9000,ROOTS)
 def test_ok(self):
  ops=[(0,1,0,('r','sec',0)),(24,1,0,('s','sec',0))]
  self.assertEqual(m.table(Img(),B(ops),'s',0x9000,ROOTS)['entries'],{0:0x333,24:0x444})
