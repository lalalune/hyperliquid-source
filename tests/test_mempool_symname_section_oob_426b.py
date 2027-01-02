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
m=grab('research/work-items/RE-001-node115-foundation-mempool-sequence-drop/verify.py',('symname',))
class Sec:
 def __init__(self,n): self.name=n
class Obj:
 sections=[Sec('.text.foo'),Sec('.text.bar')]
class S(dict):
 name=''
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'section index'):
   m.symname(Obj(),S(st_shndx=-1))
 def test_ok(self):
  self.assertEqual(m.symname(Obj(),S(st_shndx=0)),'foo')
  s=S(st_shndx=99); s.name='named'
  self.assertEqual(m.symname(Obj(),s),'named')
