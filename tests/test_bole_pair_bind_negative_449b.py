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
m=grab('research/work-items/RE-004-node115-bole-pair-values/verify.py',('bind', 'check'))
def chk(c,msg):
 if not c: raise ValueError(msg)
m.check=chk
m.START=0x1000
m.GOT={}
m.UNCAPPED=(0,b'HYPE',2)
m.LOCATION=(0,[],1)
class T(unittest.TestCase):
 def test_bug(self):
  field={'offset':-4,'symbol':'x','kind':2,'addend':-4,'width':4}
  with self.assertRaisesRegex(ValueError,'field extent'):
   m.bind(None,field,bytes(8))
 def test_ok(self):
  field={'offset':0,'symbol':'x','kind':2,'addend':-4,'width':4,'data':b'HYPE'.hex()}
  m.UNCAPPED=(0x1004,b'HYPE',2)
  class Im:
   def at(self,va,n): return b'HYPE'
  self.assertEqual(m.bind(Im(),field,struct.pack('<i',0))['destination'],'0x1004')
