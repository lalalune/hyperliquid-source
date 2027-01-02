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
m=grab('research/work-items/RE-001-node115-part-vaults-04-proof/verify.py',('decode',))
class _I:
 def __init__(s,a,z): s.address=a; s.size=z
class _MD:
 def disasm(s,raw,start): return [_I(start,1),_I(start+1,1)] if len(raw)==2 else [_I(start,1),_I(start+5,1)]
m.md=_MD()
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.decode(bytes(6),(0x1000,0x1006))
 def test_ok(self):
  self.assertEqual(sorted(m.decode(bytes(2),(0x1000,0x1002))),[0x1000,0x1001])
