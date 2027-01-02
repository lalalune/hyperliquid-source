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
m=grab('research/work-items/RE-002-i11389-p12-profile-sites-drop/verify.py',('pick',))
m.GOT=(9,)
m.compare=lambda b,a,f:{'relocation_qualified':True}
m.fields=lambda rels:[]
class N:
 def read(s,va,n): return b'01234567'
TT={'va':0x1000,'size':8,'symbol':'target'}
F={8:[('xtarget',b'aaaaaaaa',[(0,2)],None),('xtarget',b'bbbbbbbb',[(0,2)],None)]}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'ambiguous harness function'):
   m.pick(N(),F,TT)
 def test_ok(self):
  self.assertEqual(m.pick(N(),{8:[F[8][0]]},TT)[2],b'aaaaaaaa')
