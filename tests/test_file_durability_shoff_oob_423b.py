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
m=grab('research/work-items/RE-001-node115-file-durability-boundary/verify.py',('require', 'sections'))
def _elf(shoff):
 d=bytearray(128); d[:7]=b'\x7fELF\x02\x01\x01'; struct.pack_into('<Q',d,40,shoff); struct.pack_into('<HHH',d,58,64,1,0); struct.pack_into('<IIQQQQIIQQ',d,64,0,1,0,0,120,1,0,0,0,0); return bytes(d)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'section table shape'):
   m.sections(_elf(1000))
 def test_ok(self):
  self.assertEqual(list(m.sections(_elf(64))),[''])
