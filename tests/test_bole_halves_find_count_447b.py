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
m=grab('research/work-items/RE-004-bole-halves-115/verify.py',('find',))
import tempfile
class Elf:
 def get_section_by_name(self,n): return object() if n=='.text.x' else None
m.ELFFile=lambda stream: Elf()
m.extract=lambda e,name:(b'x',)
class T(unittest.TestCase):
 def test_bug(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaisesRegex(AssertionError,'exactly one'):
    m.find(Path(d),'.text.x')
 def test_ok(self):
  with tempfile.TemporaryDirectory() as d:
   Path(d,'a.o').write_bytes(b'')
   self.assertEqual(m.find(Path(d),'.text.x')[0],'.text.x')
