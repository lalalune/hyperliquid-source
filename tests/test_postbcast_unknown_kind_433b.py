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
m=grab('research/work-items/RE-001-node115-post-broadcast-targets/verify.py',('require', 'check_facts'))
class Im:
 sections=[]
 def get(s,a,z): raise AssertionError('read before kind check')
class T(unittest.TestCase):
 def test_bug(self):
  pkt={'facts':[{'address':'0x1000','kind':'bogus','label':'x'}]}
  with self.assertRaisesRegex(ValueError,'unknown fact kind'):
   m.check_facts(Im(),{},pkt,None)
 def test_ok(self):
  class Ok:
   sections=[]
   def get(s,a,z): return b'ab'
  m.check_facts(Ok(),{},{'facts':[{'address':'0x1000','kind':'bytes','hex':'6162','label':'x'}]},None)
