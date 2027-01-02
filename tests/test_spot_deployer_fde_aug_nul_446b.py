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
m=grab('research/work-items/RE-004-node115-spot-deployer-check/verify.py',('fde_parts',))
def need(ok,*w):
 if not ok: raise SystemExit('REJECT '+' '.join(map(str,w)))
m.need=need
m.uleb=lambda b,i:(0,i+1)
def sec(aug):
 b=bytearray(b'\xff'*64); struct.pack_into('<II',b,32,24,32); struct.pack_into('<I',b,4,16); b[13:13+len(aug)]=aug; return bytes(b)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'CIE augmentation'):
   m.fde_parts(sec(b'zR'),32)
 def test_ok(self):
  self.assertEqual(m.fde_parts(sec(b'zR\x00'),32)[3],'zR')
