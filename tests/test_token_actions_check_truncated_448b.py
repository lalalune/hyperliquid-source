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
m=grab('research/work-items/RE-004-i3908-spot-token-actions-block/verify.py',('check',))
m.CODE={}
m.CALLS={0x2000:(0x3000,'call')}
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.check(bytes(0x1002)),['0x2000'])
 def test_ok(self):
  blob=bytearray(0x2100)
  blob[0x1000]=0xE8
  blob[0x1001:0x1005]=struct.pack('<i',0x3000-0x2005)
  self.assertEqual(m.check(bytes(blob)),[])
