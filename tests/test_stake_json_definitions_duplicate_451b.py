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
m=grab('research/work-items/RE-004-node115-stake-discount-json-pretty/verify.py',('definitions',))
class O:
 def read_bytes(self): return b''
class T(unittest.TestCase):
 def test_bug(self):
  m.parse=lambda o:([{'name':'.x','type':1},{'name':'.rodata','type':1}],[b'',b'abcd'],{},[('x',1,1,0,2),('x',1,1,2,2)])
  with self.assertRaisesRegex(ValueError,'duplicate definition'):
   m.definitions([O()])
 def test_ok(self):
  m.parse=lambda o:([{'name':'.x','type':1},{'name':'.rodata','type':1}],[b'',b'abcd'],{},[('x',1,1,0,2)])
  self.assertEqual(m.definitions([O()]),{'x':('.rodata',b'ab')})
