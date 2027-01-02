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
m=grab('research/work-items/RE-004-node115-fees-reassess/verify.py',('same_object',))
m.library=lambda f:('crate','','src/lib.rs')
class T(unittest.TestCase):
 def test_bug(self):
  a={'kind':'location','file':'z_vendor/crate/src/lib.rs','line':1,'column':2}
  self.assertFalse(m.same_object(a,{'kind':'bytes','value':1}))
 def test_ok(self):
  a={'kind':'location','file':'z_vendor/crate/src/lib.rs','line':1,'column':2}
  self.assertTrue(m.same_object(a,dict(a)))
