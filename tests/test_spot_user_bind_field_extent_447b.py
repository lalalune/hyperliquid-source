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
m=grab('research/work-items/RE-004-node115-spot-user-check/verify.py',('bind',))
def chk(c,msg):
 if not c: raise ValueError(msg)
m.check=chk
m.GOT={}
m.LOCATION='loc'
class Im:
 def location(self,va): return 'loc'
class T(unittest.TestCase):
 def test_bug(self):
  f={'offset':100,'symbol':'x','kind':2,'addend':-4}
  with self.assertRaisesRegex(ValueError,'field extent'):
   m.bind(Im(),0x1000,f,{},0x1014,bytes(8))
 def test_ok(self):
  f={'offset':0,'symbol':'x','kind':2,'addend':-4}
  r=m.bind(Im(),0x1000,f,{},0x1014,struct.pack('<i',0x10)+bytes(4))
  self.assertEqual(r['role'],'Location')
