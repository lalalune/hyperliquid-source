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
m=grab('research/work-items/RE-001-stats-write-side-115/verify.py',('load_segments', 'fail'))
def _elf(filesz):
 d=bytearray(0x90); struct.pack_into('<Q',d,0x20,0x40); struct.pack_into('<HH',d,0x36,56,1); struct.pack_into('<IIQQQQQQ',d,0x40,1,0,0x80,0x1000,0x1000,filesz,filesz,0); d[0x80:0x90]=bytes(range(16)); return bytes(d)
m.sys=sys
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.load_segments(_elf(0x100))
 def test_ok(self):
  self.assertEqual(m.load_segments(_elf(0x10)),[(0x1000,0x80,0x10)])
