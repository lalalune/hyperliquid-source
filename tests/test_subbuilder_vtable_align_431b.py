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
m=grab('research/work-items/RE-001-node115-l1shared-high-subbuilder/verify.py',('check',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class T3:
 decode=staticmethod(lambda body,pc,off,op:0x2000)
m.tag3=T3
def run(align):
 class Img:
  relative={0x2018:0x3000}
  read=staticmethod(lambda sec,dest,n: struct.pack('<QQQ',0,20,align))
 rows=[dict(offset=1,kind=2,addend=-4,symbol_va=0)]
 return m.check(Img(),0,b'\x00'*8,rows,[(1,'488d35',0x2000,('user',20,align),None)],{'user':0x3000},False)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'vtable align'):
   run(3)
 def test_ok(self):
  self.assertEqual(run(8),[0x2000])
