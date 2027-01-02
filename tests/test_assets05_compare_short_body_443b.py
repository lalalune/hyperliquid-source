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
m=grab('research/work-items/RE-004-node115-part-assets-05-proof/verify.py',('compare',))
m.CALL=0x3c42015; m.SLOT=0x64e6dc0; m.RESOLVE=0x3c43150
def mk(n):
 t=bytearray(n); struct.pack_into('<i',t,71,m.SLOT-(m.CALL+6)); c=bytearray(t); c[71:75]=bytes(4); return bytes(c),bytes(t)
class T(unittest.TestCase):
 def test_bug(self):
  code,target=mk(76)
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.compare(code, target, m.RESOLVE)
 def test_ok(self):
  code,target=mk(341)
  self.assertIsNone(m.compare(code, target, m.RESOLVE))
