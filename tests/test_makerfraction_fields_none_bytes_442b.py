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
m=grab('research/work-items/RE-004-node115-maker-fraction-tier-rmp/verify.py',('fields_of',))
def _req(c,msg):
 if not c: raise ValueError(msg)
m.require=_req
m.PC32=2; m.PLT32=4; m.CALLEES=[]; m.STRINGS=[b'foo']
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError):
   m.fields_of([{'kind':2,'addend':-4,'offset':0,'symbol':'x','symbol_bytes':None}])
 def test_ok(self):
  self.assertEqual(m.fields_of([{'kind':2,'addend':-4,'offset':0,'symbol':'x','symbol_bytes':b'foobar'}])[0]['label'],'foo')
