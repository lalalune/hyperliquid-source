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
m=grab('research/work-items/RE-001-node115-foundation-modified-time/verify.py',('check_code',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.compare=lambda code,target,rels:{'relocation_qualified':True}
def row(kind): return dict(start=1000,relocations=[dict(offset=0,kind=kind)],bindings=[dict(addend=-4,destination=1004)])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'relocation kind'):
   m.check_code(row(999),b'yyyyyyyy',struct.pack('<i',0)+b'xxxx')
 def test_ok(self):
  m.check_code(row(4),b'yyyyyyyy',struct.pack('<i',0)+b'xxxx')
