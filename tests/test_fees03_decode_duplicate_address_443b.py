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
m=grab('research/work-items/RE-004-node115-part-fees-03-proof/verify.py',('decode', 'require'))
class I:
 def __init__(self,a,z):
  self.address=a; self.size=z
class MDc:
 rows=[]
 def disasm(self,data,start):
  return list(self.rows)
md=MDc(); m.MD=md
class T(unittest.TestCase):
 def test_bug(self):
  md.rows=[I(0x1000,1),I(0x1000,1)]
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.decode(b'ab', 0x1000)
 def test_ok(self):
  md.rows=[I(0x1000,1),I(0x1001,1)]
  self.assertEqual(sorted(m.decode(b'ab', 0x1000)), [0x1000,0x1001])
