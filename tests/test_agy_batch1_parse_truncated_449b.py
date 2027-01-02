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
m=grab('research/work-items/RE-004-node115-agy-assets-batch1/verify.py',('parse_elf64_sections',))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'truncated ELF header'):
   m.parse_elf64_sections(b'\x7fELF')
 def test_ok(self):
  data=bytearray(128)
  data[:4]=b'\x7fELF';data[4]=2;data[5]=1
  struct.pack_into('<Q',data,40,64)
  struct.pack_into('<HHH',data,58,64,1,0)
  secs=m.parse_elf64_sections(bytes(data))
  self.assertEqual(len(secs),1)
  self.assertEqual(secs[0]['name'],'')
