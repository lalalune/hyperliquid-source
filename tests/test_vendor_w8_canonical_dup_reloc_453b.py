import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(Any=object, struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-002-i11389-vendor-wave8/verify.py',('canonical_relocs',))
m.Any=object
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate relocation'):
   m.canonical_relocs([{'offset':0,'width':4,'kind':2,'addend':0},{'offset':0,'width':4,'kind':4,'addend':0}])
 def test_ok(self):
  self.assertEqual(m.canonical_relocs([{'offset':0,'width':4,'kind':2,'addend':-4}]),[(0,4,2,-4,'')])
