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
m=grab('research/work-items/RE-004-i3908-assets-token-info-serializers-wave1/verify.py',('parse_pt_load',))
def elf(phnum,size):
 b=bytearray(size); struct.pack_into('<Q',b,32,64); struct.pack_into('<HH',b,54,56,phnum)
 struct.pack_into('<IIQQQQQQ',b,64,1,5,512,4096,4096,16,16,4096)
 return bytes(b)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'program header extent'):
   m.parse_pt_load(elf(2,120))
 def test_ok(self):
  self.assertEqual(m.parse_pt_load(elf(1,256)),[(4096,4112,512)])
