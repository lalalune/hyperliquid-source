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
m=grab('research/work-items/RE-004-node115-spot-fill-marker-115/verify.py',('prologue_of',))
class _R:
 def __init__(s,address,mnemonic,op_str=''): s.address,s.mnemonic,s.op_str=address,mnemonic,op_str
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.prologue_of([_R(0x1000,'push'),_R(0x1000,'push')])
 def test_ok(self):
  self.assertEqual(m.prologue_of([_R(0x1000,'push'),_R(0x1001,'push')]),{0x1000:16,0x1001:8})
