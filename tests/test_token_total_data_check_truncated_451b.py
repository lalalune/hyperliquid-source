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
m=grab('research/work-items/RE-004-node115-token-total-rows/verify.py',('data_check',))
def need(ok,why):
 if not ok: raise ValueError(why)
m.need=need
class Sec:
 name='.rodata'
 def data(self): return b'0123456789'
class E:
 def get_section(self,i): return Sec()
 def get_section_by_name(self,n): return None
def entry(value): return (E(),{'st_shndx':1,'name':'x','st_value':value,'st_size':4})
class Node:
 def read(self,d,n): return (b'89' if d==999 else b'0123')[:n]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'truncated constant'):
   m.data_check(None,Node(),999,entry(8),-4,4)
 def test_ok(self):
  self.assertIn('4 bytes',m.data_check(None,Node(),0,entry(0),-4,4))
