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
m=grab('research/work-items/RE-001-node115-foundation-file-value-placement/verify.py',('place',))
m.START=0x1000
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
_fields=[dict(offset=i*4,kind=9 if i==5 else 2,addend=-4) for i in range(6)]
class T(unittest.TestCase):
 def test_bug(self):
  m.bindings=lambda image: [dict(role='report slot' if i==5 else 'x',destination=0x90000000) for i in range(6)]
  with self.assertRaisesRegex(ValueError,'displacement range'):
   m.place(object(),bytes(174),_fields)
 def test_ok(self):
  m.bindings=lambda image: [dict(role='report slot' if i==5 else 'x',destination=0x1000+i*4+4) for i in range(6)]
  body,entries=m.place(object(),bytes(174),_fields)
  self.assertEqual(len(body),174)
  self.assertEqual([e['displacement'] for e in entries],[0]*6)
