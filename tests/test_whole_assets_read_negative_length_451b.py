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
m=grab('research/work-items/RE-004-node115-whole-assets-proof/verify.py',('read',))
class S:
 def seek(self,o): self.o=o
 def read(self,n): return b'0123456789abcdef'[self.o:self.o+n if n>=0 else None]
class E:
 stream=S()
m.loads=[{'p_vaddr':0x1000,'p_filesz':16,'p_offset':0}]
m.elf=E()
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'negative read length'):
   m.read(0x1000,-1)
 def test_ok(self):
  self.assertEqual(m.read(0x1000,4),b'0123')
