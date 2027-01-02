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
m=grab('research/work-items/RE-001-twin-inner-queries-21f0-2760-115/verify.py',('scan_calls',))
class _R: stdout=' 11000:\te8 fb 0f 00 00\tcall 12000\n'
class _S:
 @staticmethod
 def run(*a,**k): return _R()
m.subprocess=_S; m.BIN='x'; m.EXEC=[(0,0x1000,16)]
_d=bytearray(16); _d[0]=0xe8; struct.pack_into('<i',_d,1,0x2000-0x1005); _DATA=bytes(_d)
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.scan_calls(_DATA,0x2000),[])
 def test_ok(self):
  _R.stdout=' 1000:\te8 fb 0f 00 00\tcall 2000\n'; self.assertEqual(m.scan_calls(_DATA,0x2000),[(0x1000,'call')])
