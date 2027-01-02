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
m=grab('research/work-items/RE-001-node115-foundation-file-value/verify.py',('check',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.ERROR=0x7777
m.EDGES={0x1000:(0x2000,)}
m.SLOTS={}
m.sha=lambda b: 'x'
m.read=lambda im,a,n: b'abcd'
m.v=dict(compare=lambda s,t,f: dict(relocation_qualified=True),displacement=lambda t,s,o: 0x2000)
class _Im:
 def exact_fde(self,start): return (start,start+4)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'unknown start'):
   m.check(_Im(),0x9999,b'abcd',[])
 def test_ok(self):
  row=m.check(_Im(),0x1000,b'abcd',[dict(kind=2,addend=-4,offset=0)])
  self.assertEqual(row['destinations'],['0x2000'])
