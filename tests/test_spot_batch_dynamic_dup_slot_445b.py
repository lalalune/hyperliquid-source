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
m=grab('research/work-items/RE-004-node115-spot-batch-linked/verify.py',('dynamic',))
def chk(c,msg):
 if not c: raise ValueError(msg)
m.check=chk; m.P={'SLOTS':{'x':(0x1000,0x2000)}}
m.io=types.SimpleNamespace(BytesIO=lambda b:b)
class Sym:
 name='memcpy'
class Dyn:
 def __init__(self,rows): self.rows=rows
 def data(self): return b''.join(struct.pack('<QQq',*r) for r in self.rows)
 def __getitem__(self,k): return 0
class Elf:
 def __init__(self,rows): self.dyn=Dyn(rows)
 def get_section_by_name(self,n): return self.dyn
 def get_section(self,i): return types.SimpleNamespace(get_symbol=lambda j:Sym())
ROWS=[(0x1000,8,0x9999),(0x1000,8,0x2000),(0x64df508,(3<<32)|6,0)]
m.ELFFile=lambda data: Elf(ROWS)
class Img:
 data=b''
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.dynamic(Img())
 def test_ok(self):
  ROWS.pop(0)
  self.assertEqual(m.dynamic(Img())[0x1000],(8,0x2000))
