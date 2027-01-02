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
m=grab('research/work-items/RE-004-node115-open-order-row/verify.py',('validate',))
def _req(c,msg):
 if not c: raise ValueError(msg)
m.require=_req
m.compare=lambda s,t,f:{'relocation_qualified':True}
TB=bytes(4)+struct.pack('<i',0)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.validate(TB,TB,0x1000,[{'offset':-4,'target_va':'0x1000'}])
 def test_ok(self):
  self.assertTrue(m.validate(TB,TB,0x1000,[{'offset':0,'target_va':'0x1004'}])['relocation_qualified'])
