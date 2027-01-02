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
m=grab('research/work-items/RE-001-node115-lower-l1map-strict/verify.py',('resolve',))
class T(unittest.TestCase):
 def test_bug(self):
  b={'relocations':[dict(kind=4,offset=0,addend=-4),dict(kind=4,offset=8,addend=-4)]}
  with self.assertRaisesRegex(ValueError,'duplicate relocation kind'):
   m.resolve(0x1000,bytes(16),b)
 def test_ok(self):
  b={'relocations':[dict(kind=4,offset=0,addend=-4),dict(kind=9,offset=8,addend=-4)]}
  self.assertEqual(sorted(m.resolve(0x1000,bytes(16),b)),[4,9])
