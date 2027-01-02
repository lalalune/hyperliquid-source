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
m=grab('research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/verify.py',('packed_date_sub', 'pack_date', 'is_leap_year', 'days_from_ce', 'ce_from_days', 'require'))
class T(unittest.TestCase):
 def test_bug(self):
  raw=m.pack_date(2025,100)
  self.assertIsNone(m.packed_date_sub(raw,-1))
 def test_ok(self):
  raw=m.pack_date(2025,100)
  self.assertEqual(m.packed_date_sub(raw,0),raw)
  self.assertEqual(m.packed_date_sub(raw,1),m.pack_date(2025,99))
