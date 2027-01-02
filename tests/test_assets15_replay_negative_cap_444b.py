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
m=grab('research/work-items/RE-004-node115-part-assets-15-proof/verify.py',('check', 'Frontier', 'replay'))
m.OWNER=0x1000; m.OLD=0x1080; m.NEW=0x1200; m.GROW=1; m.FINISH=2; m.ERROR=3; m.PUSH=4
m.SLOTS={}; m.ALLOC=5; m.REALLOC=6; m.LIMIT=7; m.NULL=8
class Mem:
 def __init__(self): self.d={}; self.statics={}
 def write(self,a,n,v): self.d[a]=v
 def read(self,a,n): return self.d.get(a,0)
class Mach:
 def __init__(self,image,patches=None): self.memory=Mem(); self.real=set(); self.slots={}; self.seen=set()
 def run(self,pc,regs): raise m.Frontier()
m.x=types.SimpleNamespace(Machine=Mach,RDI=1,RSI=2,RAX=3)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.replay(None, -1, True)
 def test_ok(self):
  row,seen=m.replay(None, 0, True)
  self.assertEqual(row[0], 0)
