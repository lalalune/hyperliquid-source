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
m=grab('research/work-items/RE-004-node115-spot-deploy-genesis-55c2db0/verify.py',('compile_functions',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
import tempfile
m.TRIPLE='x86_64-unknown-linux-gnu'; m.ROOT=Path('.')
class SP:
 @staticmethod
 def run(cmd,cwd=None,check=False):
  d=Path(cmd[-1])/m.TRIPLE/'release/deps'; d.mkdir(parents=True,exist_ok=True)
  for i in range(SP.n): (d/('libindexmap-%d.rlib'%i)).write_bytes(b'')
m.subprocess=SP
class Spec:
 build=[['cargo']]
def target(n):
 SP.n=n; return Path(tempfile.mkdtemp())/'build'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'exactly one indexmap rlib'):
   m.compile_functions(Spec(),target(0))
 def test_ok(self):
  self.assertEqual(m.compile_functions(Spec(),target(1)),[])
