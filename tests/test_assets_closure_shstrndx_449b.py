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
m=grab('research/work-items/RE-004-node115-assets-closure/verify.py',('parse_elf_sections',))
def elf(shstrndx):
 data=bytearray(256)
 struct.pack_into('<Q',data,0x28,64)
 struct.pack_into('<HHH',data,0x3A,64,1,shstrndx)
 struct.pack_into('<IIQQQQ',data,64,0,3,0,0,192,5)
 data[192:197]=b'\x00abc\x00'
 return bytes(data)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'shstrndx out of range'):
   m.parse_elf_sections(elf(9))
 def test_ok(self):
  self.assertEqual(m.parse_elf_sections(elf(0)),{'':(0,192,5)})
