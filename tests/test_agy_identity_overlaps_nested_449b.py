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
m=grab('research/work-items/RE-004-node115-agy-fees-identity-closure/verify.py',('check_code_overlaps', 'to_int'))
class T(unittest.TestCase):
 def test_bug(self):
  ws=[{'start':0,'end':100},{'start':10,'end':20},{'start':30,'end':40}]
  self.assertEqual(m.check_code_overlaps(ws),2)
 def test_ok(self):
  ws=[{'start':0,'end':10},{'start':10,'end':20},{'start':25,'end':30}]
  self.assertEqual(m.check_code_overlaps(ws),0)
