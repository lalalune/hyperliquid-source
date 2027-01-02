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
m=grab('research/work-items/RE-004-node115-start-fee-trial/verify.py',('location',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
def fake(length):
 secs=[{'name':'.data'},{'name':'.rodata'}]
 content=[b'01234567'+struct.pack('<QII',length,1,2),b'abc']
 by={'.rela.data':struct.pack('<QQq',0,1<<32,0)}
 syms=[('a',0,0,0,0),('b',0,1,0,0)]
 return lambda parsed,name:((secs,content,by,syms),0,0)
class T(unittest.TestCase):
 def test_bug(self):
  m.defined=fake(10)
  with self.assertRaisesRegex(ValueError,'Location path truncated'):
   m.location([], 'x')
 def test_ok(self):
  m.defined=fake(3)
  self.assertEqual(m.location([], 'x'),('abc',1,2))
