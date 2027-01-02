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
m=grab('research/work-items/RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches/verify.py',('extract_obj_functions',))
def make(off):
 secs=[(0,'.rela.text.x',4,0,0,24,0,1),(1,'.text.x',1,0,24,6,0,0)]
 m.parse_elf_sections=lambda o:secs
 return struct.pack('<QQq',off,0,0)+b'123456'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'past section end'):
   m.extract_obj_functions(make(4),lambda n:True)
 def test_ok(self):
  self.assertEqual(m.extract_obj_functions(make(0),lambda n:True)[0][2],[0])
