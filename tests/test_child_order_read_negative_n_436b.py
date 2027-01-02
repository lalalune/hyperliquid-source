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
m=grab('research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/child-order/verify.py',('read',))
def _chk(ok,detail):
 if not ok: raise ValueError(detail)
m.check=_chk; m.sec={'.text':{'address':0x1000,'offset':0,'size':16}}; m.elf=bytes(range(16))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.read('.text',0x1000,-1)
 def test_ok(self):
  self.assertEqual(m.read('.text',0x1002,2),bytes([2,3]))
