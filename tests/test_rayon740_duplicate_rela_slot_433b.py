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
m=grab('research/work-items/RE-001-node115-rayon-collect-with-consumer-564b740/verify.py',('find_rela_dyn_map',))
SECS={'.rela.dyn':{'offset':0,'size':48}}
DATA=struct.pack('<QQq',0x1000,8,111)+struct.pack('<QQq',0x1000,8,222)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'duplicate RELATIVE'):
   m.find_rela_dyn_map(DATA,SECS)
 def test_ok(self):
  ok=struct.pack('<QQq',0x1000,8,111)+struct.pack('<QQq',0x2000,8,222)
  self.assertEqual(m.find_rela_dyn_map(ok,SECS),{0x1000:111,0x2000:222})
