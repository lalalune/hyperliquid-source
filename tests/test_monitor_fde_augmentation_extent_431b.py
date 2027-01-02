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
m=grab('research/work-items/RE-001-node115-monitor-future-drops/verify.py',('fde_parts', 'uleb', 'need'))
def run(ln):
 sec=bytearray(64); struct.pack_into('<II',sec,16,20,20); sec[32]=ln
 return m.fde_parts(bytes(sec),16)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'augmentation extent'):
   run(100)
 def test_ok(self):
  self.assertEqual(run(0)[1:],(33,0,''))
