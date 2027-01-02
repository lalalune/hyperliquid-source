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
m=grab('research/work-items/RE-002-i11389-vendor-wave6/verify.py',('compare_window',))
class BP:
 @staticmethod
 def compare(s,t,relocs): return {'raw_equal_bytes':1,'non_relocation_difference_offsets':[],'relocation_qualified':True}
m.load_byte_progress=lambda: BP
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'past end'):
   m.compare_window(b'\x01\x02',b'\x01\x02',[{'offset':1,'width':4}])
 def test_ok(self):
  self.assertEqual(m.compare_window(b'\x01\x02',b'\x09\x02',[{'offset':0,'width':1}]),(1,0,True))
