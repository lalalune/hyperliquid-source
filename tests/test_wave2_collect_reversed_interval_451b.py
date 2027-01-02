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
m=grab('research/work-items/RE-004-node115-stream-e1-fees-book-logic-wave2-byte-matches/verify.py',('_collect_json_intervals', '_to_int'))
m.TEXT_VA=0x1000
class T(unittest.TestCase):
 def test_bug(self):
  out=[]
  with self.assertRaisesRegex(ValueError,'reversed interval'):
   m._collect_json_intervals({'start':0x2000,'end':0x1000},out)
 def test_ok(self):
  out=[]
  m._collect_json_intervals({'start':0x1000,'end':0x2000},out)
  self.assertEqual(out,[(0x1000,0x2000)])
