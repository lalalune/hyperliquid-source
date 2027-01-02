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
m=grab('research/work-items/RE-004-node115-fee-validator-route-115/verify.py',('relative_relocations', 'Reject'))
m.sections=lambda data:[{'type':4,'size':48,'offset':0,'name':'.rela.dyn'}]
class T(unittest.TestCase):
 def test_bug(self):
  data=struct.pack('<QQq',0x2000,8,0x1111)+struct.pack('<QQq',0x2000,8,0x2222)
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.relative_relocations(data)
 def test_ok(self):
  data=struct.pack('<QQq',0x2000,8,0x1111)+struct.pack('<QQq',0x2008,8,0x2222)
  self.assertEqual(m.relative_relocations(data),{0x2000:0x1111,0x2008:0x2222})
