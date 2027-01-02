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
m=grab('research/work-items/RE-002-i11364-unwind-sweep-vaults-seqmap-json/verify.py',('dec',))
class U: FIELDS=('range','cfa','cie','personality','lsda','types')
m.unwind=U
m.HEX=('cfa','cie','lsda')
R={'range':(0,16),'cfa':'0102','cie':'03','personality':'pers','lsda':None,'types':['a','b']}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'types must be a list'):
   m.dec(dict(R,types='ab'))
 def test_ok(self):
  self.assertEqual(m.dec(R)['types'],('a','b'))
  self.assertEqual(m.dec(R)['cfa'],b'\x01\x02')
