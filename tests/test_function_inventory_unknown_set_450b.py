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
m=grab('research/work-items/RE-004-node115-fees-function-inventory/verify.py',('check',))
import collections
m.collections=collections
m.ME='fees'
m.SEEDS=set()
m.LOWER=set()
class F:
 by={0x1000:(0,0x1010)}
 locations={0x1000:[]}
 component={}
 travels=set()
class T(unittest.TestCase):
 def test_bug(self):
  rows=[{'start_va':'0x1000','end_va':'0x1010','set':'X','rule':''}]
  self.assertEqual(m.check(rows,F,{}),[('unknown set','0x1000')])
 def test_ok(self):
  rows=[{'start_va':'0x1000','end_va':'0x1010','set':'A','rule':''}]
  self.assertEqual(m.check(rows,F,{}),[])
