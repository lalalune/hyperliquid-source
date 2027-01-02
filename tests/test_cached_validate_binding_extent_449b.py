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
m=grab('research/work-items/RE-004-node115-cached-fee-state/verify.py',('validate',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
m.compare=lambda body,target,rels:{'relocation_qualified':True}
m.START=0x1000
m.BINDINGS=[(100,2,0x2000)]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'binding extent'):
   m.validate(b'',bytes(8),[])
 def test_ok(self):
  m.BINDINGS=[(0,2,0x1014)]
  self.assertTrue(m.validate(b'',struct.pack('<i',16),[])['relocation_qualified'])
