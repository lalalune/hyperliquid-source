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
m=grab('research/work-items/RE-004-node115-spot-numbers/verify.py',('tls_fields',))
def need(ok,*w):
 if not ok: raise SystemExit('REJECT '+' '.join(map(str,w)))
m.need=need
class T(unittest.TestCase):
 def test_bug(self):
  rel=[{'offset':6,'kind':19}]
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.tls_fields(bytes(8),bytes(8),rel)
 def test_ok(self):
  rel=[{'offset':0,'kind':19}]; m.tls_fields(bytes(8),bytes(8),rel)
  self.assertEqual(rel[0]['relaxation'],'tlsgd-gd-le')
