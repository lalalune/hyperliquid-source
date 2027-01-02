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
m=grab('research/work-items/RE-004-i3908-b-activation/verify.py',('text_offset',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
class T(unittest.TestCase):
 def test_bug(self):
  m.sections=lambda image: []
  with self.assertRaisesRegex(ValueError,'exactly one .text'):
   m.text_offset(None)
 def test_ok(self):
  m.sections=lambda image: [dict(name='.data',offset=0,address=0),dict(name='.text',offset=512,address=4096)]
  self.assertEqual(m.text_offset(None),512-4096)
