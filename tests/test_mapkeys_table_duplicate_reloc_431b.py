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
m=grab('research/work-items/RE-001-node115-map-keys-to-set/verify.py',('Obj',))
m.need=lambda ok,*w: (_ for _ in ()).throw(ValueError(' '.join(map(str,w)))) if not ok else None
def run(rows):
 o=m.Obj.__new__(m.Obj); o.rel={0:rows}; return o.table(0,0,4,7,0)
class T(unittest.TestCase):
 def test_bug(self):
  sy=('',2,7,100,0)
  with self.assertRaisesRegex(ValueError,'duplicate table relocation'):
   run([(0,2,0,sy),(0,2,4,sy)])
 def test_ok(self):
  self.assertEqual(run([(0,2,0,('',2,7,100,0))]),[100])
