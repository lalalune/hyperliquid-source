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
m=grab('research/work-items/RE-004-bole-summary-115/verify.py',('place',))
m.sha256=hashlib.sha256
class T(unittest.TestCase):
 def test_bug(self):
  rels=[dict(offset=0,kind=4,addend=-4,symbol='foo')]
  with self.assertRaisesRegex(AssertionError,'displacement range'):
   m.place(0,bytes(8),rels,[(0,4,'foo',1<<40)],bytes(8))
 def test_ok(self):
  rels=[dict(offset=0,kind=4,addend=-4,symbol='foo')]
  t=bytearray(8); struct.pack_into('<i',t,0,16)
  self.assertEqual(len(m.place(0,bytes(8),rels,[(0,4,'foo',20)],bytes(t))),64)
