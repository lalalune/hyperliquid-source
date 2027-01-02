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
m=grab('research/work-items/RE-001-node115-part-foundation-13-proof/verify.py',('body',))
SZ=[0]
m.unpack=lambda fmt,data: (20,0x1004-0xca6ed8,0x2000-0x1000-8,SZ[0])
m.read=lambda va,n: bytes.fromhex('1400000000000000017a5200017810011b') if va==0xca6ed8 else b'\x90'*n
class H:
 hexdigest=lambda s: 'exp'
m.sha256=lambda data: H()
class I:
 group=lambda s,g: False
m.decode=lambda start,data: {start:I()} if data else {}
m.cs=type('C',(),{'CS_GRP_JUMP':1})()
class T(unittest.TestCase):
 def test_bug(self):
  SZ[0]=0
  with self.assertRaisesRegex(AssertionError,'empty FDE body'):
   m.body(0x1000,0x2000,0x2000,'exp')
 def test_ok(self):
  SZ[0]=1
  self.assertEqual(sorted(m.body(0x1000,0x2000,0x2001,'exp')),[0x2000])
