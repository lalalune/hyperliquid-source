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
m=grab('research/work-items/RE-001-node115-liner-flush-admission/verify.py',('dynamic_symbol',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class Img:
 sections=[dict(name='.dynsym',offset=24,size=24),dict(name='.dynstr',offset=48,size=5)]
 data=bytes(24)+struct.pack('<IBBHQQ',1,0,0,0,0x1000,3)+b'\x00foo\x00'+bytes(27)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'dynamic symbol info'):
   m.dynamic_symbol(Img(),-1)
 def test_ok(self):
  self.assertEqual(m.dynamic_symbol(Img(),0)['name'],'foo')
