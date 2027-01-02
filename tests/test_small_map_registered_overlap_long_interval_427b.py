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
m=grab('research/work-items/RE-001-node115-foundation-small-map-drop-bool-rows/verify.py',('registered',))
import bisect
m.bisect=bisect;m.ROOT='.'
class BP:
 @staticmethod
 def load_registry(root):
  return {'windows':[dict(start=s,end=e,id=f'w{s}',target='node115') for s,e in [(0,1000),(10,20),(30,40)]]}
m.byte_progress=BP
class T(unittest.TestCase):
 def test_bug(self):
  self.assertTrue(m.registered()(500,600))
 def test_ok(self):
  self.assertFalse(m.registered()(2000,2100))
