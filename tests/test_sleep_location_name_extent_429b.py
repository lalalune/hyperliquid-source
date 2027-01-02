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
m=grab('research/work-items/RE-001-node115-foundation-sleep-retry/verify.py',('location',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.HERE=Path('/tmp')
class Obj:
 def __init__(self,d,data,size):
  self._d=d; self.data={'sec':struct.pack('<QQII',0,size,581,17),'pathsec':data}
 def operands(self,section): return [(0,1,self._d,(None,'pathsec',0))]
class Img:
 def relative(self): return {}
 def location(self,dest,rel): return ('library/std/src/sys/thread/unix.rs',581,17)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'location name extent'):
   m.location(Img(),0x64c3bc8,Obj(-100,b'x'*200,10),'sec')
 def test_ok(self):
  name=b'library/std/src/sys/thread/unix.rs'
  got=m.location(Img(),0x64c3bc8,Obj(0,name,len(name)),'sec')
  self.assertEqual(got['source'][0],name.decode())
