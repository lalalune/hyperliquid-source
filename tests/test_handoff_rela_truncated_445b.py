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
m=grab('research/work-items/RE-004-node115-spot-amount-batch-handoff/verify.py',('_relocation_target',))
class T(unittest.TestCase):
 def test_bug(self):
  secs=[{'name':'.rela.dyn','type':4,'offset':0,'size':24}]
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m._relocation_target(bytes(10),secs,0x1000)
 def test_ok(self):
  secs=[{'name':'.rela.dyn','type':4,'offset':0,'size':24}]
  data=struct.pack('<QQq',0x1000,8,0x2000)
  self.assertEqual(m._relocation_target(data,secs,0x1000),0x2000)
