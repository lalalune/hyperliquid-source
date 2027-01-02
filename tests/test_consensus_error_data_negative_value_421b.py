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
m=grab('research/work-items/RE-001-node115-consensus-error-fields/verify.py',('data',))
class _Sec:
 def data(self): return bytes(range(16))
class _Elf:
 def get_section(self,n): return _Sec()
_elf=_Elf()
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'symbol extent'):
   m.data(_elf,{'st_shndx':1,'st_value':-4,'st_size':20})
 def test_ok(self):
  self.assertEqual(m.data(_elf,{'st_shndx':1,'st_value':2,'st_size':3}),bytes([2,3,4]))
