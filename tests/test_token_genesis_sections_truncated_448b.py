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
m=grab('research/work-items/RE-004-i3916-assets-token-genesis-ser-mod/verify.py',('sections',))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'truncated ELF header'):
   m.sections(bytes(16))
 def test_ok(self):
  blob=bytearray(0x80)
  struct.pack_into('<Q',blob,0x28,0x40)
  struct.pack_into('<HHH',blob,0x3A,64,1,0)
  rows=m.sections(bytes(blob))
  self.assertEqual(len(rows),1)
  self.assertEqual(rows[0]['name'],'')
