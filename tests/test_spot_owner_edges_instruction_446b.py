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
m=grab('research/work-items/RE-004-node115-spot-owner-linked/verify.py',('edges',))
def chk(c,msg):
 if not c: raise ValueError(msg)
m.check=chk
m.Q={'direct':lambda ins:0x2000}
class Ins:
 mnemonic='call'
class Node:
 def instructions(self,va): return [types.SimpleNamespace(address=va+3,mnemonic='call')]
class Model:
 def code(self,addr): return bytes(4)+struct.pack('<i',0xff8)+bytes(8)
OBJS={0x1000:(None,'v',types.SimpleNamespace(data=lambda:bytes(16))),0x2000:(None,'x',types.SimpleNamespace(data=lambda:bytes(16)))}
ADDR={0x1000:0x5000,0x2000:0x6000}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.edges(Node(),Model(),OBJS,ADDR,0x1000,[{'offset':9}],[0x2000])
 def test_ok(self):
  out=m.edges(Node(),Model(),OBJS,ADDR,0x1000,[{'offset':4}],[0x2000])
  self.assertEqual(out[0][1],'0x2000')
