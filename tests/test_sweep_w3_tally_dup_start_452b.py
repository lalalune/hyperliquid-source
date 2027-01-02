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
m=grab('research/work-items/RE-002-i11364-unwind-sweep-w3/verify.py',('tally',))
from collections import Counter, defaultdict
m.Counter=Counter; m.defaultdict=defaultdict
class C:
 WEAK=8
 @staticmethod
 def record_bytes(t,s): return (10,2)
m.compare=C
R={'start':'1000','prior':'-','result':'equal','literal':'9'}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate window row'):
   m.tally(None,[R,dict(R)])
 def test_ok(self):
  self.assertEqual(m.tally(None,[R])['open.equal']['windows'],1)
