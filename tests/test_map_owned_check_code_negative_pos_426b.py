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
m=grab('research/work-items/RE-001-node115-foundation-map-owned/verify.py',('check_code',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.compare=lambda c,t,r:{'relocation_qualified':True}
class T(unittest.TestCase):
 def test_bug(self):
  row={'start':0x1000,'relocations':[{'offset':-4,'kind':4}],'bindings':[{'addend':-4,'destination':0x1000}]}
  with self.assertRaisesRegex(ValueError,'field offset'):
   m.check_code(row,b'',b'\0'*8)
 def test_ok(self):
  row={'start':0x1000,'relocations':[{'offset':0,'kind':4}],'bindings':[{'addend':-4,'destination':0x1004}]}
  m.check_code(row,b'',b'\0'*8)
