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
m=grab('research/work-items/RE-001-node115-l1shared-low-extra-prune/verify.py',('symbols',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class Elf:
 def __init__(self,n): self.n=n
 def table(self,name): return b'\x00foo\x00' if name=='.strtab' else struct.pack('<IBBHQQ',self.n,0,0,0,0x1000,3)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'symbol name offset'):
   m.symbols(Elf(999))
 def test_ok(self):
  self.assertEqual(m.symbols(Elf(1)),[('foo',0x1000,3)])
