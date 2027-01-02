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
m=grab('research/work-items/RE-001-node115-foundation-tmp-path/verify.py',('function',))
import tempfile
class Obj:
 functions={'x_tmp_path17h':None}
m.Build=lambda raw: Obj()
def make(n):
 d=Path(tempfile.mkdtemp())
 for i in range(n): (d/f'pt.base.{i}.rcgu.o').write_bytes(b'x')
 return d
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'one function for tmp_path'):
   m.function(make(2),'tmp_path')
 def test_ok(self):
  self.assertEqual(m.function(make(1),'tmp_path')[1],'x_tmp_path17h')
