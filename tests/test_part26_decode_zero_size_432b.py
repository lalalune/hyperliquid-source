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
m=grab('research/work-items/RE-001-node115-part-foundation-26-proof/verify.py',('decode',))
SZ=[0]
class F:
 def seek(s,o): s.o=o
 def read(s,n=-1):
  return b'AUG!' if n==4 else struct.pack('<IIiI',12,0x1004-0x500,0x2000-0x1000-8,SZ[0]) if n==16 else b'\x90'*max(n,0)
class Elf:
 get_section_by_name=lambda s,name: {'sh_offset':0,'sh_addr':0,'sh_size':0x10000}
class I:
 size=1; address=0x2000
class Dec:
 disasm=lambda s,body,start: [I()]
m.decoder=Dec()
class T(unittest.TestCase):
 def test_bug(self):
  SZ[0]=0
  with self.assertRaisesRegex(AssertionError,'empty FDE body'):
   m.decode(F(),Elf(),0x1000,0x500,b'AUG!',0x2000,0)
 def test_ok(self):
  SZ[0]=1
  self.assertEqual(len(m.decode(F(),Elf(),0x1000,0x500,b'AUG!',0x2000,1)),1)
