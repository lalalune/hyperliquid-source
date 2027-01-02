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
m=grab('research/work-items/RE-001-node115-l1shared-low-nonce-lookup/verify.py',('location',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
P=b'/x/src/map/core/entry.rs'
class Elf:
 def __init__(self,count): self.count=count
 def read(self,va,size): return struct.pack('<QII',self.count,202,26) if size==16 else P
 def relative(self,va): return 0x5000
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'panic path length'):
   m.location(Elf(1000000),0x1000)
 def test_ok(self):
  self.assertEqual(m.location(Elf(len(P)),0x1000),P)
