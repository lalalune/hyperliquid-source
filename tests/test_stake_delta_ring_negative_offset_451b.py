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
m=grab('research/work-items/RE-004-node115-stake-delta/verify.py',('ring_body',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
NAME='.text._ZN5allocXVecDeque$LT$T$C$A$GT$4iter17h'
class T(unittest.TestCase):
 def test_bug(self):
  m.sections=lambda o:[{'name':NAME,'offset':-4,'size':8}]
  with self.assertRaisesRegex(ValueError,'ring section extent'):
   m.ring_body([b'0123456789'])
 def test_ok(self):
  m.sections=lambda o:[{'name':NAME,'offset':0,'size':4}]
  sym,body=m.ring_body([b'0123456789'])
  self.assertEqual(body,b'0123')
