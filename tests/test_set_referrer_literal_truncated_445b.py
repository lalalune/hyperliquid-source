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
m=grab('research/work-items/RE-004-node115-set-referrer/verify.py',('extract',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
m.BINDINGS=[(2,'anon.',0x7c624d,-4)]; m.LITERALS={0x7c624d:20}
BODY=bytes(32)
def parsed(at):
 secs=[{'name':''},{'name':'.text.sym'}]
 by={'.text.sym':BODY,'.rela.text.sym':struct.pack('<QQq',0,(1<<32)|2,-4),'.gcc_except_table.sym':b'1234'}
 syms=[('sym',2,1,0,32),('anon.x',0,1,at,0)]
 return [(secs,[b'',BODY],by,syms)]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.extract(parsed(100),'sym',32)
 def test_ok(self):
  out=m.extract(parsed(0),'sym',32)
  self.assertEqual(len(out[3]['0x7c624d']),40)
