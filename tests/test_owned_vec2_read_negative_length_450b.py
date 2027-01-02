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
m=grab('research/work-items/RE-004-node115-fee-owned-vec-rmp-2/verify.py',('image_reader',))
m.sections=lambda image:[{'flags':2,'type':1,'address':0x1000,'size':16,'offset':0}]
class T(unittest.TestCase):
 def test_bug(self):
  read=m.image_reader(bytes(range(16)))
  with self.assertRaisesRegex(ValueError,'negative read length'):
   read(0x1004,-1)
 def test_ok(self):
  read=m.image_reader(bytes(range(16)))
  self.assertEqual(read(0x1004,3),bytes([4,5,6]))
