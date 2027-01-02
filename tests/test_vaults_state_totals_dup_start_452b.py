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
m=grab('research/work-items/RE-002-i11364-unwind-sweep-vaults-state-writers/verify.py',('totals',))
class C:
 @staticmethod
 def record_bytes(t,s): return (10,2)
m.compare=C
ROW='1000\tp\t-\tequal\tr\ts\t9\tb\tsym'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate window row'):
   m.totals(None,[ROW,ROW])
 def test_ok(self):
  self.assertEqual(m.totals(None,[ROW])['equal']['windows'],1)
