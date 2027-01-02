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
m=grab('research/work-items/RE-001-node115-foundation-mapped-inventory/verify.py',('_parse_sections',))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'truncated ELF'):
   m._parse_sections(b'\x7fELF')
 def test_ok(self):
  raw=bytearray(192)
  struct.pack_into('<Q',raw,40,64)
  struct.pack_into('<HHH',raw,58,64,1,0)
  struct.pack_into('<IIQQQQ',raw,64,0,0,0,0x1000,128,16)
  self.assertEqual(m._parse_sections(bytes(raw)),{'':(0x1000,128,16)})
