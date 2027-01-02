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
m=grab('research/work-items/RE-004-spot-map-115/verify.py',('placed',))
class T(unittest.TestCase):
 def test_bug(self):
  row={'body':bytes(16).hex(),'destinations':[0x2000,0x3000],'relocations':[{'offset':0,'addend':-4},{'offset':0,'addend':-4}]}
  with self.assertRaisesRegex(ValueError,'duplicate field offset'):
   m.placed(row,0x1000)
 def test_ok(self):
  row={'body':bytes(16).hex(),'destinations':[0x2000],'relocations':[{'offset':0,'addend':-4}]}
  self.assertEqual(struct.unpack_from('<i',m.placed(row,0x1000),0)[0],0x2000-0x1000-4)
