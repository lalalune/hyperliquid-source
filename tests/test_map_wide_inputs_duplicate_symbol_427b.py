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
m=grab('research/work-items/RE-001-node115-foundation-map-wide/verify.py',('inputs',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
import tempfile
class O:
 symbols=[('sym','.text',0)]
m.bucket={'Build':lambda data:O()}
def run(n):
 d=Path(tempfile.mkdtemp())
 for i in range(n): (d/f'driver.wide.{i}.rcgu.o').write_bytes(b'x')
 return m.inputs(d)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate symbol'):
   run(2)
 def test_ok(self):
  with self.assertRaisesRegex(ValueError,'layout inputs'):
   run(1)
