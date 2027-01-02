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
m=grab('research/work-items/RE-004-node115-fees-mapped-inventory/verify.py',('_scan_e8_calls',))
class Im:
 data=bytes([0xe8,0,0,0,0])
 def offset(self,va): return va-0x1000
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'reversed scan range'):
   m._scan_e8_calls(Im(),0x1010,0x1000,{0x1005})
 def test_ok(self):
  self.assertEqual(m._scan_e8_calls(Im(),0x1000,0x1005,{0x1005}),[0x1005])
