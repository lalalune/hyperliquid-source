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
m=grab('research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/verify.py',('model_stake_discount', 'f64_from_hex', 'f64_hex', 'require'))
TIERS=[(m.f64_hex(10.0),m.f64_hex(0.05)),(m.f64_hex(100.0),m.f64_hex(0.1))]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.model_stake_discount(TIERS,float('nan'))
 def test_ok(self):
  self.assertEqual(m.model_stake_discount(TIERS,50.0),0.05)
  self.assertEqual(m.model_stake_discount(TIERS,0.0),0.0)
