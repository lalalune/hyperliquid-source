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
m=grab('research/work-items/RE-004-node115-indexed-fee-credit/verify.py',('validate',))
def _req(c,msg):
 if not c: raise ValueError(msg)
m.require=_req
m.compare=lambda s,t,f:{'relocation_qualified':True}
F=[{'offset':0,'destination':0x1004},{'offset':0,'destination':0x1004}]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.validate(b'12345678',bytes(8),0x1000,F)
 def test_ok(self):
  self.assertTrue(m.validate(b'12345678',bytes(8),0x1000,F[:1])['relocation_qualified'])
