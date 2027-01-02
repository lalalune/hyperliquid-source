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
m=grab('research/work-items/RE-001-node115-l1shared-low-extra-agent-map/verify.py',('assess',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.START=0; m.END=16
m.dest=lambda c,b,o: 0x1111 if b else 0x2000
class S:
 compare=staticmethod(lambda a,b,f:{'equal_non_relocation_bytes':719})
m.sweep=S
def run(o):
 m.EXPECTED=[(o,2,'e8',0x2000,'sym')]
 code=bytearray(16); code[o-1 if o>0 else 11]=0xe8
 f=[dict(offset=o,type=2,addend=-4,symbol='xsymx',compiled_va=0x1111,target_va=0x2000)]
 return m.assess(bytes(code),bytes(code),0x1000,f)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'field offset'):
   run(-4)
 def test_ok(self):
  self.assertEqual(run(1)['equal_non_relocation_bytes'],719)
