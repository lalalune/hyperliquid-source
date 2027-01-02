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
m=grab('research/work-items/RE-004-node115-agy-assets-batch1/verify.py',('read_target_body',))
SECS=[{'type':1,'flags':4,'addr':0x1000,'size':0x100,'offset':0}]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'reversed target range'):
   m.read_target_body(bytes(0x100),SECS,0x1010,0x1000)
 def test_ok(self):
  self.assertEqual(m.read_target_body(b'0123456789abcdef',SECS,0x1002,0x1005),b'234')
