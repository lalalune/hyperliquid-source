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
m=grab('research/work-items/RE-004-node115-spot-twap-view-units/verify.py',('spec', 'token_bytes', 'round_half_away', 'minutes_from_ms', 'Stop'))
import math
from fractions import Fraction
m.math=math
m.Fraction=Fraction
m.MAX=(1<<64)-1
m.E8=100000000
m.b2f=lambda x:x
m.f2b=lambda x:x
def case(base_sz):
 return types.SimpleNamespace(pair=1,npairs=10,lk_tag=5,lk_value=0,alloc_fail=False,base=0,quote=1,base_sz=base_sz,quote_wei=9,ntokens=2,kind=1,lots=100,price=0,extra_a=0,extra_b=0,secs=60,stamp=1,flags=0)
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.spec(case(9),[10.0],[1.0]*20),('panic',('table',)))
 def test_ok(self):
  r=m.spec(case(0),[10.0],[1.0]*20)
  self.assertEqual(r[0],'ok')
  self.assertEqual(r[1]['size'],10.0)
