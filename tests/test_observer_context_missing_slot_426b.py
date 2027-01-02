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
m=grab('research/work-items/RE-001-node115-foundation-observer/verify.py',('context',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.SITES={}; m.SLOTS={0x10:0x20}; m.read=lambda im,a,n:b''
class Im:
 rel={}
 def relative(self): return self.rel
 def exact_fde(self,a): return (a,a+(5747 if a==0x1547530 else 909))
class T(unittest.TestCase):
 def test_bug(self):
  im=Im(); im.rel={}
  with self.assertRaisesRegex(ValueError,'observer slots'):
   m.context(im)
 def test_ok(self):
  im=Im(); im.rel={0x10:0x20}
  self.assertEqual(m.context(im),{})
