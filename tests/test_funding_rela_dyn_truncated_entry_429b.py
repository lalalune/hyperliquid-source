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
m=grab('research/work-items/RE-001-node115-funding-rate-44d8590/verify.py',('find_rela_dyn_map',))
class T(unittest.TestCase):
 def test_bug(self):
  secs={'.rela.dyn':{'offset':0,'size':25}}
  with self.assertRaisesRegex(ValueError,'rela.dyn extent'):
   m.find_rela_dyn_map(bytes(64),secs)
 def test_ok(self):
  data=struct.pack('<QQq',0x1000,8,0x2000)
  secs={'.rela.dyn':{'offset':0,'size':24}}
  self.assertEqual(m.find_rela_dyn_map(data,secs),{0x1000:0x2000})
