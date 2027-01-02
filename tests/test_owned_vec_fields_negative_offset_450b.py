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
m=grab('research/work-items/RE-004-node115-fee-owned-vec-rmp/verify.py',('fields_of',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
m.CALLEES=['write_uint']
m.PC32=2
m.PLT32=4
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'negative relocation offset'):
   m.fields_of([{'offset':-4,'kind':4,'addend':-4,'symbol':'xwrite_uint'}])
 def test_ok(self):
  rows=m.fields_of([{'offset':0,'kind':4,'addend':-4,'symbol':'xwrite_uint'}])
  self.assertEqual(rows[0]['label'],'write_uint')
