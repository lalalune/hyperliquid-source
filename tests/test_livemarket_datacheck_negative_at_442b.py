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
m=grab('research/work-items/RE-004-node115-live-market-ids/verify.py',('data_check', 'need'))
class _Sec:
 name='.rodata'
 def data(s): return b'0123456789'
class _E:
 def get_section(s,i): return _Sec()
 def get_section_by_name(s,n): return None
class _Y(dict):
 name='k'
class _Node:
 def __init__(s,v): s.v=v
 def read(s,d,n): return s.v[:n]
Y=_Y(st_shndx=1,st_value=0,st_size=4)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(SystemExit):
   m.data_check(None,_Node(b'4567'),0x2000,(_E(),Y),-10,4)
 def test_ok(self):
  self.assertIn('equal',m.data_check(None,_Node(b'0123'),0x2000,(_E(),Y),-4,4))
