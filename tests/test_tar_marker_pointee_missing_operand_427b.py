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
m=grab('research/work-items/RE-001-node115-foundation-tar-marker/verify.py',('pointee',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class B:
 data={'.rodata':b'abcd'}
 def operands(self,sec): return [(0,1,0,(None,'.rodata',0))]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'pointee operand'):
   m.pointee(B(),'.text',99,2)
 def test_ok(self):
  self.assertEqual(m.pointee(B(),'.text',0,2),b'ab')
