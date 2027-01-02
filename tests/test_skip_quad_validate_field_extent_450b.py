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
m=grab('research/work-items/RE-004-node115-fee-skip-zero-quad-rmp/verify.py',('validate',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
m.compare=lambda body,target,fields:{'relocation_qualified':True}
m.PC32=2
m.PLT32=4
m.STRING_VA={}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'field extent'):
   m.validate(lambda va,n:b'',{0x1004},0x1000,bytes(8),b'', [{'offset':100,'kind':4,'label':'x'}])
 def test_ok(self):
  result,bound=m.validate(lambda va,n:b'',{0x1004},0x1000,bytes(8),b'',[{'offset':0,'kind':4,'label':'x'}])
  self.assertEqual(bound[0]['symbol_va'],0x1004)
