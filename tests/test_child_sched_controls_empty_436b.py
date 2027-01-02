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
m=grab('research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/child-schedules/verify.py',('controls',))
def _chk(ok,detail):
 if not ok: raise ValueError(detail)
m.check=_chk; m.sha=lambda b:bytes(b).hex(); m.compare=lambda s,t,r:{'relocation_qualified':len(s)>1 and s[1]==1}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.controls(b'\x01',b'\x02',[])
 def test_ok(self):
  m.controls(b'\x01\x00',b'\x02\x00',[{'offset':1}])
