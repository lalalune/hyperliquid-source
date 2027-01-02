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
m=grab('research/work-items/RE-001-node115-mempool-index-authorized-displacement/verify.py',('call_candidates',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class Img:
 sections=[dict(name='.text',address=0x1000,size=8,offset=0)]
 data=b'\xe8'+struct.pack('<i',0x2000-0x1005)+b'\x00'*3
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'call prefix'):
   m.call_candidates(Img(),0x2000,b'')
 def test_ok(self):
  self.assertEqual(m.call_candidates(Img(),0x2000,b'\xe8'),[0x1000])
