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
m=grab('research/work-items/RE-004-fees-user-bytes/verify.py',('lsda_rows', 'positions'))
def ops():
 return [types.SimpleNamespace(address=0x1000,size=4)]
class T(unittest.TestCase):
 def test_bug(self):
  data=bytes.fromhex('ff9b6d01')+bytes([10,0x80])
  with self.assertRaisesRegex(AssertionError,'truncated LSDA'):
   m.lsda_rows(data,ops())
 def test_ok(self):
  data=bytes.fromhex('ff9b6d01')+bytes([4,0,0,0,0])
  rows,tail=m.lsda_rows(data,ops())
  self.assertEqual(rows,[[1,1,None,0]])
  self.assertEqual(tail,'')
