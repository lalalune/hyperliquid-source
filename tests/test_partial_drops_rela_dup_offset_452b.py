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
m=grab('research/work-items/RE-002-i11389-partial-drops-and-u8-de/verify.py',('parse_elf',))
def mk(dup):
 d=bytearray(512)
 struct.pack_into('<Q',d,32,0); struct.pack_into('<HH',d,54,56,0)
 struct.pack_into('<Q',d,40,64); struct.pack_into('<HHH',d,58,64,3,1)
 shstr=b'\0.shstrtab\0.rela.dyn\0'; d[256:256+len(shstr)]=shstr
 struct.pack_into('<IIQQQQIIQQ',d,128,1,3,0,0,256,len(shstr),0,0,1,0)
 struct.pack_into('<IIQQQQIIQQ',d,192,11,4,0,0,320,48,0,0,8,24)
 struct.pack_into('<QQq',d,320,0x1000,8,0)
 struct.pack_into('<QQq',d,344,0x1000 if dup else 0x2000,8,0)
 return bytes(d)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate .rela.dyn offset'):
   m.parse_elf(mk(True))
 def test_ok(self):
  self.assertEqual(len(m.parse_elf(mk(False))[2]),2)
