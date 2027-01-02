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
m=grab('research/work-items/RE-004-i3913-b-stake/verify.py',('table_targets',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'jump table extent'):
   m.table_targets(0x1000,0x2000,bytes(8))
 def test_ok(self):
  data=struct.pack('<5i',*[0x1870,0x18DA,0x1944,0x19AE,0x8DB])
  self.assertEqual(m.table_targets(0,0,data),[hex(x) for x in (0x1870,0x18DA,0x1944,0x19AE,0x8DB)])
