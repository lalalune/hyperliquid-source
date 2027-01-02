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
m=grab('research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740/verify.py',('read_elf_va',))
import tempfile
def make():
 data=bytearray(220)
 data[:4]=b'\x7fELF';data[4]=2;data[5]=1
 struct.pack_into('<Q',data,32,64)
 struct.pack_into('<HH',data,54,56,1)
 struct.pack_into('<IIQQQQ',data,64,1,5,120,0x1000,0x1000,100)
 data[120:220]=bytes(range(100))
 f=tempfile.NamedTemporaryFile(delete=False);f.write(bytes(data));f.close()
 return Path(f.name)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'negative read size'):
   m.read_elf_va(make(),0x1000,-1)
 def test_ok(self):
  self.assertEqual(m.read_elf_va(make(),0x1002,3),bytes([2,3,4]))
