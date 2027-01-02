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
m=grab('research/work-items/RE-004-node115-fee-credit-identity/verify.py',('destination',))
m.target_bytes=lambda img,start,end: bytes([0,0,0,0,0xe8])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'field extent'):
   m.destination(None,0x1000,bytes(5),{'offset':0})
 def test_ok(self):
  m.target_bytes=lambda img,start,end: bytes([0,0,0,0xe8])+struct.pack('<i',16)
  self.assertEqual(m.destination(None,0x1000,bytes(8),{'offset':4}),'call 0x1018')
